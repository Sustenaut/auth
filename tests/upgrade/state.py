"""What a Keycloak holds, read through its admin API, and what changed of it since.

record() reads each realm's settings, keys, users (credentials, groups, roles, linked
identities), groups, roles, clients (secrets, roles, session counts), client scopes,
identity providers, authentication flows and components. vanished_or_changed() compares
two records one way: everything the first holds must be in the second, the same. What the
second adds (a new Keycloak's new defaults, a new attribute) is not a change; what it drops
or rewrites is. Nothing here knows our realms, so the same check fits any Keycloak.
"""

from __future__ import annotations

import base64
from typing import Any

import httpx
from cryptography import x509
from cryptography.hazmat.primitives import serialization

# Keys that tell list items apart, in the order tried: an item is matched by the first of them it has.
IDENTITY = ("id", "kid", "clientId", "alias", "providerId", "name", "username")

# Keys a server is free to change between two reads without anything having changed, each with
# why. Empty until an upgrade shows one: add it here, never by loosening the comparison.
IGNORED: set[str] = set()


def _get(api: httpx.Client, path: str, **params) -> Any:
    answer = api.get(path, params=params or None)
    answer.raise_for_status()
    return answer.json()


def _user(api: httpx.Client, user: dict) -> dict:
    uid = user["id"]
    mappings = _get(api, f"/users/{uid}/role-mappings")
    return {
        **user,
        "credentials": _get(api, f"/users/{uid}/credentials"),
        "groups": sorted(g["path"] for g in _get(api, f"/users/{uid}/groups", max=10000)),
        "realmRoles": sorted(r["name"] for r in mappings.get("realmMappings", [])),
        "clientRoles": {c["client"]: sorted(r["name"] for r in c["mappings"])
                        for c in (mappings.get("clientMappings") or {}).values()},
        "federatedIdentities": _get(api, f"/users/{uid}/federated-identity"),
    }


def _groups(api: httpx.Client, groups: list[dict]) -> list[dict]:
    out = []
    for group in groups:
        mappings = _get(api, f"/groups/{group['id']}/role-mappings")
        children = group.get("subGroups") or (
            _get(api, f"/groups/{group['id']}/children", max=10000, briefRepresentation="false")
            if group.get("subGroupCount") else [])
        out.append({**group, "roleMappings": mappings, "subGroups": _groups(api, children)})
    return out


def _client(api: httpx.Client, client: dict) -> dict:
    cid = client["id"]
    extra: dict[str, Any] = {
        "roles": _get(api, f"/clients/{cid}/roles", briefRepresentation="false"),
        "sessions": _get(api, f"/clients/{cid}/session-count")["count"],
        "offlineSessions": _get(api, f"/clients/{cid}/offline-session-count")["count"],
    }
    confidential = not client.get("publicClient") and not client.get("bearerOnly")
    if confidential and client.get("protocol", "openid-connect") == "openid-connect":
        extra["clientSecret"] = _get(api, f"/clients/{cid}/client-secret").get("value")
    return {**client, **extra}


def _key_of(key: dict) -> dict:
    """A realm key, its certificate by the key it certifies: a generated key's self-signed
    certificate (ecdsa-generated with ecGenerateCertificate) is made again, with new dates, each
    time Keycloak starts, so a restart alone would change it. The key in it may not change."""
    out = {k: key.get(k) for k in ("kid", "algorithm", "type", "use", "publicKey", "providerId")}
    if key.get("certificate"):
        cert = x509.load_der_x509_certificate(base64.b64decode(key["certificate"]))
        out["certifiedKey"] = base64.b64encode(cert.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)).decode()
    return out


def realm(api: httpx.Client) -> dict:
    """One realm, api's base URL being its admin address (…/admin/realms/<realm>)."""
    return {
        "settings": _get(api, ""),
        "keys": [_key_of(key) for key in _get(api, "/keys")["keys"]],
        "users": [_user(api, u) for u in _get(api, "/users", max=10000, briefRepresentation="false")],
        "groups": _groups(api, _get(api, "/groups", max=10000, briefRepresentation="false")),
        "roles": _get(api, "/roles", max=10000, briefRepresentation="false"),
        "clients": [_client(api, c) for c in _get(api, "/clients", max=10000)],
        "clientScopes": _get(api, "/client-scopes"),
        "identityProviders": _get(api, "/identity-provider/instances"),
        "flows": [{**f, "executions": _get(api, f"/authentication/flows/{f['alias']}/executions")}
                  for f in _get(api, "/authentication/flows")],
        "requiredActions": _get(api, "/authentication/required-actions"),
        "components": _get(api, "/components"),
    }


def record(admin: str, auth: httpx.Auth, realms: list[str]) -> dict:
    """Every realm in realms, from the Keycloak whose admin address is admin."""
    out = {}
    for name in realms:
        with httpx.Client(base_url=f"{admin}/admin/realms/{name}", auth=auth, timeout=60) as api:
            out[name] = realm(api)
    return out


# What a difference line never shows the value of, only that it changed: secrets and credential
# data (the step 2 run reads a restored copy of real data, whose job logs must not hold them).
SECRET = ("clientSecret", "secret", "credentials", "credentialData", "secretData", "registrationAccessToken")


def _shown(value: Any, path: str) -> str:
    if any(f".{name}" in path for name in SECRET):
        return "<redacted>"
    return f"{value!r:.120}"


def _key(item: Any) -> Any:
    if isinstance(item, dict):
        for field in IDENTITY:
            if item.get(field) is not None:
                return (field, item[field])
    return None


def vanished_or_changed(before: Any, after: Any, path: str = "") -> list[str]:
    """Where after lacks or differs from what before holds, one line each."""
    if isinstance(before, dict):
        if not isinstance(after, dict):
            return [f"{path}: was an object, now {_shown(after, path)}"]
        found = []
        for key, value in before.items():
            if key in IGNORED:
                continue
            if key not in after:
                found.append(f"{path}.{key}: gone (was {_shown(value, f'{path}.{key}')})")
            else:
                found += vanished_or_changed(value, after[key], f"{path}.{key}")
        return found
    if isinstance(before, list):
        if not isinstance(after, list):
            return [f"{path}: was a list, now {_shown(after, path)}"]
        keyed = {_key(item): item for item in after if _key(item) is not None}
        found = []
        for index, item in enumerate(before):
            key = _key(item)
            if key is not None:
                where = f"{path}[{key[0]}={key[1]}]"
                if key in keyed:
                    found += vanished_or_changed(item, keyed[key], where)
                else:
                    found.append(f"{where}: gone")
            elif item not in after:
                found.append(f"{path}[{index}]: {_shown(item, path)} gone")
        return found
    if before != after:
        return [f"{path}: {_shown(before, path)} -> {_shown(after, path)}"]
    return []
