"""Steps for features/tokens.feature, against the local compose stack (its
fixtures and Givens are in conftest.py)."""

from __future__ import annotations

import base64
import hashlib
import secrets
import urllib.parse

import httpx
from conftest import email, group, names, pt, user_id
from pytest_bdd import parsers, scenarios, then, when

scenarios("tokens.feature")

CLIENTS = {"storage-cli": pt.StorageSignIn, "convergence-cli": pt.ConvergenceSignIn}


class ConsoleSignIn(pt.Opportunity):
    """oauth2-proxy's side of the code flow for console.sustenaut.eu: PKCE and the client's secret."""

    client, callback = "console", "https://console.sustenaut.eu/oauth2/callback"
    secret = pt.pf.ENV["SUSTENAUT_TEST_CLIENT_SECRET"]

    def _seen(self, request):
        query = urllib.parse.parse_qs(urllib.parse.urlparse(request.url).query)
        if request.url.startswith(self.callback) and query.get("state") == [self.state]:
            self.landed = request.url

    def start(self, page) -> None:
        self.landed, self.state, self.verifier = None, secrets.token_urlsafe(8), secrets.token_urlsafe(48)
        challenge = base64.urlsafe_b64encode(hashlib.sha256(self.verifier.encode()).digest()).rstrip(b"=").decode()
        page.goto(f"{pt.REALM}/protocol/openid-connect/auth?" + urllib.parse.urlencode({
            "client_id": self.client, "response_type": "code", "scope": "openid email profile",
            "redirect_uri": self.callback, "state": self.state,
            "code_challenge": challenge, "code_challenge_method": "S256"}))

    def tokens(self, page, wait: float = 20) -> dict | None:
        for _ in range(int(wait * 4)):
            if self.landed:
                break
            page.wait_for_timeout(250)
        if not self.landed:
            return None
        code = urllib.parse.parse_qs(urllib.parse.urlparse(self.landed).query)["code"][0]
        return self.ask(grant_type="authorization_code", code=code, redirect_uri=self.callback,
                        code_verifier=self.verifier).raise_for_status().json()

    @classmethod
    def ask(cls, **form: str) -> httpx.Response:
        return httpx.post(f"{pt.REALM}/protocol/openid-connect/token",
                          data={**form, "client_id": cls.client, "client_secret": cls.secret})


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


@when(parsers.parse('"{name}" signs in to the console'))
def signs_in_to_console(browser, world, name):
    context = browser.new_context()
    site, page = ConsoleSignIn(context), context.new_page()
    site.start(page)
    pt.code_in(page, email(name))
    world["tokens"] = site.tokens(page) or {}
    assert world["tokens"].get("access_token"), f"{name} got no token from the console's client"
    context.close()


@when("the console's sign-in proxy signs them out with their ID token")
def signs_out_of_console(world):
    # What oauth2-proxy's --backend-logout-url does: one request of its own, without the browser's cookies.
    httpx.get(f"{pt.REALM}/protocol/openid-connect/logout",
              params={"id_token_hint": world["tokens"]["id_token"]}).raise_for_status()


@then(parsers.parse('the console\'s sign-in proxy reads "{roles}" from the ID token'))
def id_token_roles(world, roles):
    claims = pt.jwt_claims(world["tokens"]["id_token"])
    assert claims.get("access") == names(roles) and claims.get("aud") == "console", claims


@then("the console can refresh the token no more")
def refresh_refused(world):
    answer = ConsoleSignIn.ask(grant_type="refresh_token", refresh_token=world["tokens"]["refresh_token"])
    assert answer.status_code == 400 and answer.json().get("error") == "invalid_grant", answer.text
