"""What every feature run against the local compose stack shares (README "Run it"): the admin
API's helpers, the controller signed in to the access page once, and the Givens that start
the team realm clean and make permission sets. features/permission-sets.feature's and
features/tokens.feature's steps both take them from here."""

from __future__ import annotations

import os
import sys
import time
from pathlib import Path

import httpx
import pytest
from playwright.sync_api import sync_playwright
from pytest_bdd import given, parsers

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "dev"))
sys.path.insert(0, str(ROOT))
import prove_family as pf  # noqa: E402
import prove_team as pt  # noqa: E402

DOMAIN = pt.DOMAIN
SECRET = "permission-sets-" + pf.ENV["KC_ADMIN_PASSWORD"][:16]
SOURCE = "sustenaut.access.source"


def email(name: str) -> str:
    return pt.CONTROLLER if name == "controller" else f"{name}.team@example.org"


def name_of(address: str) -> str:
    return address.split("@")[0].removesuffix(".team")


def names(text: str) -> list[str]:
    return [n.strip() for n in text.split(",") if n.strip()]


# ---- fixtures -----------------------------------------------------------------------------


@pytest.fixture(scope="module")
def api():
    with httpx.Client(base_url=f"{pf.KC}/admin/realms/team", auth=pf._AdminToken(), timeout=30) as client:
        yield client


@pytest.fixture(scope="module")
def browser():
    with sync_playwright() as pw:
        chrome = pw.chromium.launch(channel=os.environ.get("PW_CHANNEL", "chrome"),
                                    args=["--host-resolver-rules=MAP opportunity.sustenaut.eu ~NOTFOUND"])
        yield chrome
        chrome.close()


@pytest.fixture(scope="module")
def controller(api, browser):
    """The controller's account (made if missing) and their browser, signed in to the page."""
    me = pt.user(api, pt.CONTROLLER)
    if not me:
        api.post("/users", json={"username": pt.CONTROLLER, "email": pt.CONTROLLER, "emailVerified": True,
                                 "enabled": True}).raise_for_status()
        me = pt.user(api, pt.CONTROLLER)
    elif not me.get("enabled"):
        api.put(f"/users/{me['id']}", json={**me, "enabled": True}).raise_for_status()
    role = api.get("/roles/controller").json()
    api.post(f"/users/{me['id']}/role-mappings/realm", json=[role]).raise_for_status()
    context, page = pt.page_as(browser, pt.CONTROLLER)
    yield context, page
    context.close()


@pytest.fixture
def world():
    """What a scenario keeps between its steps."""
    return {}


# ---- the admin API ------------------------------------------------------------------------


def client_id(api) -> str:
    return pf.client_rep(api, DOMAIN)["id"]


def user_id(api, name: str) -> str:
    return pt.user(api, email(name))["id"]


def top_groups(api) -> list[dict]:
    return api.get("/groups", params={"max": 1000, "briefRepresentation": "false"}).json()


def group(api, name: str) -> dict:
    return next((g for g in top_groups(api) if g["name"] == name), {})


def make_set(api, name: str, roles: list[str], people: list[str], description: str = "") -> str:
    found = group(api, name)
    if not found:
        api.post("/groups", json={"name": name, "attributes": {"description": [description]}}).raise_for_status()
        found = group(api, name)
    cid = client_id(api)
    reps = [api.get(f"/clients/{cid}/roles/{r}").json() for r in roles]
    if reps:
        api.post(f"/groups/{found['id']}/role-mappings/clients/{cid}", json=reps).raise_for_status()
    for person in people:
        api.put(f"/users/{user_id(api, person)}/groups/{found['id']}").raise_for_status()
    return found["id"]


# ---- given --------------------------------------------------------------------------------


@given(parsers.parse('the team realm starts clean, with the permissions "{permissions}"'))
def clean(api, controller, permissions):
    me = pt.user(api, pt.CONTROLLER)
    for old in api.get("/users", params={"max": 1000}).json():
        if old["id"] != me["id"]:
            api.delete(f"/users/{old['id']}").raise_for_status()
    for old in api.get("/groups", params={"max": 1000}).json():
        api.delete(f"/groups/{old['id']}").raise_for_status()
    for old in [c for c in api.get("/clients").json() if (c.get("attributes") or {}).get("sustenaut.app.state")]:
        api.delete(f"/clients/{old['id']}").raise_for_status()
    api.post("/clients", json={
        "clientId": DOMAIN, "name": DOMAIN, "enabled": True, "protocol": "openid-connect", "publicClient": False,
        "secret": SECRET, "standardFlowEnabled": True, "directAccessGrantsEnabled": False, "redirectUris": [pt.CALLBACK],
        "attributes": {"sustenaut.app.state": "active", "sustenaut.app.domain": DOMAIN,
                       "sustenaut.app.email": pt.REGISTRANT, "pkce.code.challenge.method": "S256",
                       # No DNS record stands behind this client: the re-check must not come before the scenario ends.
                       "sustenaut.app.nextCheck": str(int(time.time()) + 86400), "sustenaut.app.misses": "0"},
        "protocolMappers": [{"name": "access", "protocol": "openid-connect", "protocolMapper": "sustenaut-access",
                             "config": {"id.token.claim": "true", "access.token.claim": "true",
                                        "userinfo.token.claim": "true", "introspection.token.claim": "true"}}],
    }).raise_for_status()
    pt.CLIENT["client_secret"] = SECRET
    cid = client_id(api)
    for role in names(permissions):
        api.post(f"/clients/{cid}/roles", json={"name": role}).raise_for_status()
        rep = api.get(f"/clients/{cid}/roles/{role}").json()
        if role != "doc-reviewers":  # the move gives it its source
            rep["attributes"] = {SOURCE: ["registration"]}
            api.put(f"/clients/{cid}/roles/{role}", json=rep).raise_for_status()
    for person, active in (("anna", True), ("bob", True), ("carl", False)):
        attributes = {"sustenaut.signedInAt": [str(int(time.time()))]} if active else {}
        api.post("/users", json={"username": email(person), "email": email(person), "emailVerified": True,
                                 "enabled": True, "firstName": person.title(), "attributes": attributes}).raise_for_status()


@given(parsers.parse('the set "{name}" holds "{roles}" with "{people}"'))
def a_set(api, name, roles, people):
    make_set(api, name, names(roles), names(people), description=f"The {name} set")
