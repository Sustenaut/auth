"""Two records of a Keycloak compared one way: what the first holds that the second lacks or holds
differently, one line each. What the second adds (a new Keycloak's new defaults, a new attribute)
is not a change; what it drops or rewrites is. Items in lists are matched by their identity key.

Secrets never show, only that they changed. A private comparison (step 2's, on a restored copy of
the real database) shows no values at all: a line names where something vanished or changed, by
path and ids, and nothing that was there, since attributes and settings can hold people's
addresses. Users are matched by id first, so their lines never carry a username or email.

Standard library only: the recorder image and ci's suite use it without httpx.
"""

from __future__ import annotations

from typing import Any

# Keys that tell list items apart, in the order tried: an item is matched by the first of them it has.
IDENTITY = ("id", "kid", "clientId", "alias", "providerId", "name", "username")

# Keys a server is free to change between two reads without anything having changed, each with
# why. Empty until an upgrade shows one: add it here, never by loosening the comparison.
IGNORED: set[str] = set()

# What a difference line never shows the value of, only that it changed: secrets and credential
# data (the step 2 run reads a restored copy of real data, whose job logs must not hold them).
SECRET = ("clientSecret", "secret", "credentials", "credentialData", "secretData", "registrationAccessToken")


def _shown(value: Any, path: str, private: bool) -> str:
    if private or any(f".{name}" in path for name in SECRET):
        return "<redacted>"
    return f"{value!r:.120}"


def _key(item: Any) -> Any:
    if isinstance(item, dict):
        for field in IDENTITY:
            if item.get(field) is not None:
                return (field, item[field])
    return None


def vanished_or_changed(before: Any, after: Any, path: str = "", private: bool = False) -> list[str]:
    """Where after lacks or differs from what before holds, one line each."""
    if isinstance(before, dict):
        if not isinstance(after, dict):
            return [f"{path}: was an object, now {_shown(after, path, private)}"]
        found = []
        for key, value in before.items():
            if key in IGNORED:
                continue
            if key not in after:
                found.append(f"{path}.{key}: gone (was {_shown(value, f'{path}.{key}', private)})")
            else:
                found += vanished_or_changed(value, after[key], f"{path}.{key}", private)
        return found
    if isinstance(before, list):
        if not isinstance(after, list):
            return [f"{path}: was a list, now {_shown(after, path, private)}"]
        keyed = {_key(item): item for item in after if _key(item) is not None}
        found = []
        for index, item in enumerate(before):
            key = _key(item)
            if key is not None:
                # A username names a person; ids, client ids, aliases and names name configuration.
                shown = "<redacted>" if private and key[0] == "username" else key[1]
                where = f"{path}[{key[0]}={shown}]"
                if key in keyed:
                    found += vanished_or_changed(item, keyed[key], where, private)
                else:
                    found.append(f"{where}: gone")
            elif item not in after:
                found.append(f"{path}[{index}]: {_shown(item, path, private)} gone")
        return found
    if before != after:
        return [f"{path}: {_shown(before, path, private)} -> {_shown(after, path, private)}"]
    return []
