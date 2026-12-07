"""Steps for features/tokens.feature, against the local compose stack, as
test_permission_sets.py runs (its fixtures and Givens are this feature's too)."""

from __future__ import annotations

import httpx
from conftest import email, group, names, pt, user_id
from pytest_bdd import parsers, scenarios, then, when

scenarios("tokens.feature")

CLIENTS = {"storage-cli": pt.StorageSignIn, "convergence-cli": pt.ConvergenceSignIn}


def _claims(world) -> dict:
    return pt.jwt_claims(world["tokens"]["access_token"])


@when(parsers.parse('"{name}" signs in on their machine with "{client}"'))
def signs_in(browser, world, name, client):
    context = browser.new_context()
    site, page = CLIENTS[client](context), context.new_page()
    site.start(page)
    pt.code_in(page, email(name))
    world["tokens"], world["client"] = site.tokens(page) or {}, client
    assert world["tokens"].get("access_token"), f"{name} got no token from {client}"
    context.close()


@when(parsers.parse('"{name}" leaves the set "{set_name}"'))
def leaves(api, name, set_name):
    api.delete(f"/users/{user_id(api, name)}/groups/{group(api, set_name)['id']}").raise_for_status()


@when("the token is refreshed")
def refreshed(world):
    answer = httpx.post(f"{pt.REALM}/protocol/openid-connect/token", data={
        "grant_type": "refresh_token", "client_id": world["client"], "refresh_token": world["tokens"]["refresh_token"]})
    answer.raise_for_status()
    world["tokens"] = answer.json()


@then(parsers.parse('the token is for "{audience}" from "{client}"'))
def token_for(world, audience, client):
    claims = _claims(world)
    aud = claims.get("aud") if isinstance(claims.get("aud"), list) else [claims.get("aud")]
    assert aud == [audience] and claims.get("azp") == client and claims.get("email_verified") is True, claims
    assert claims["exp"] - claims["iat"] == 300, claims


@then(parsers.parse('its access claim is "{roles}"'))
def access_claim(world, roles):
    assert _claims(world).get("access") == names(roles), _claims(world).get("access")


@then("its access claim is empty")
def access_claim_empty(world):
    assert _claims(world).get("access") == [], _claims(world).get("access")
