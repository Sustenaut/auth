# /// script
# requires-python = ">=3.12"
# dependencies = ["httpx>=0.27"]
# ///
"""Proof that two Keycloak pods on one database act as one, as they do for the minute a rolling
deploy runs both (k8s/keycloak.yaml: RollingUpdate, maxSurge 1, maxUnavailable 0).

The compose stack's `cluster` profile starts a second Keycloak (keycloak-2, on port 8081) on
the same database, with the same image and settings; both form an Infinispan cluster
(KC_CACHE=ispn, discovery through the database: jdbc-ping). Checked, each against what
local caches would do instead:

- a person switched off through one pod is switched off at once on the other, though the
  other had them cached (local caches would keep serving the cached, enabled account: a
  removal that doesn't hold);
- a change to a person's name made through one pod is seen at once on the other;
- a sign-in started on one pod continues on the other: the page that comes back is the
  same page a sign-in kept on one pod gets (local caches lose the sign-in in progress and
  start it again).
"""
import html
import os
import re
import secrets
import sys
import time
from pathlib import Path

import httpx

HERE = Path(__file__).resolve().parent
ONE = os.environ.get("AUTH_KC", "http://localhost:8080")
TWO = os.environ.get("AUTH_KC2", "http://localhost:8081")
# Both pods answer for the same address (KC_HOSTNAME): the second is reached on its own
# port, with the address the first one's pages name.
HOST = httpx.URL(ONE).netloc.decode()
ENV = dict(
    line.split("=", 1)
    for line in (HERE.parent / ".env").read_text().splitlines()
    if "=" in line and not line.startswith("#")
)
PERSON = "cluster-proof@example.org"
CLIENT_ID = "cluster-proof"
REDIRECT = f"{ONE}/cluster-proof/callback"
results: list[tuple[str, bool, str]] = []


def check(name: str, ok: bool, detail: str = "") -> None:
    ok = bool(ok)
    results.append((name, ok, detail))
    print(("PASS " if ok else "FAIL ") + name + (f" — {detail}" if detail else ""), flush=True)


class _AdminToken(httpx.Auth):
    """The master admin's token from the first pod, fetched again before it expires."""

    def __init__(self):
        self.token, self.fetched = None, 0.0

    def auth_flow(self, request):
        if time.time() - self.fetched > 45:
            self.token = httpx.post(
                f"{ONE}/realms/master/protocol/openid-connect/token",
                data={"grant_type": "password", "client_id": "admin-cli", "username": "admin",
                      "password": ENV["KC_ADMIN_PASSWORD"]},
            ).raise_for_status().json()["access_token"]
            self.fetched = time.time()
        request.headers["Authorization"] = f"Bearer {self.token}"
        yield request


def admin(base: str) -> httpx.Client:
    # The same address on both pods, so the token's issuer is right on either.
    return httpx.Client(base_url=f"{base}/admin/realms/family", auth=_AdminToken(), headers={"Host": HOST})


def wait_ready(base: str, timeout: float = 300) -> bool:
    end = time.time() + timeout
    while time.time() < end:
        try:
            if httpx.get(f"{base}/realms/family", headers={"Host": HOST}).status_code == 200:
                return True
        except httpx.TransportError:
            pass
        time.sleep(3)
    return False


def eventually(test, timeout: float = 5) -> bool:
    """Within a few seconds: invalidation crosses the cluster asynchronously."""
    end = time.time() + timeout
    while True:
        if test():
            return True
        if time.time() > end:
            return False
        time.sleep(0.25)


def login_form(base: str, client: httpx.Client) -> str:
    """Start a sign-in at the family realm on one pod; the form's action, as the page gives it."""
    page = client.get(f"{base}/realms/family/protocol/openid-connect/auth", params={
        "client_id": CLIENT_ID, "response_type": "code", "scope": "openid", "redirect_uri": REDIRECT,
        "state": secrets.token_urlsafe(8)}, headers={"Host": HOST})
    found = re.search(r'<form[^>]*\baction="([^"]+)"', page.text)
    return html.unescape(found.group(1)) if found else ""


def fields(text: str) -> list[str]:
    """The page's shape: the names of its inputs, in order."""
    return re.findall(r'<input[^>]*\bname="([^"]+)"', text)


def submit(action: str, base: str, client: httpx.Client) -> httpx.Response:
    """Send the form to `base`, whichever pod that is: the action names the first pod's address."""
    url = httpx.URL(action)
    return client.post(f"{base}{url.raw_path.decode()}", data={"username": PERSON}, headers={"Host": HOST})


def main() -> int:
    check("both pods are up", wait_ready(ONE) and wait_ready(TWO))
    one, two = admin(ONE), admin(TWO)
    for old in one.get("/users", params={"username": PERSON, "exact": "true"}).json():
        one.delete(f"/users/{old['id']}").raise_for_status()
    for old in one.get("/clients", params={"clientId": CLIENT_ID}).json():
        one.delete(f"/clients/{old['id']}").raise_for_status()

    one.post("/users", json={"username": PERSON, "email": PERSON, "emailVerified": True,
                             "enabled": True}).raise_for_status()
    uid = one.get("/users", params={"username": PERSON, "exact": "true"}).json()[0]["id"]

    # The second pod reads the person, and so caches them.
    cached = two.get(f"/users/{uid}").json()
    check("the second pod sees the person the first created", cached.get("enabled") is True, str(cached)[:200])

    stamp = secrets.token_hex(6)
    one.put(f"/users/{uid}", json=dict(cached, firstName=f"Proof {stamp}")).raise_for_status()
    check("a change made through one pod is seen at once on the other",
          eventually(lambda: two.get(f"/users/{uid}").json().get("firstName") == f"Proof {stamp}"))

    one.post("/clients", json={"clientId": CLIENT_ID, "enabled": True, "publicClient": True,
                               "standardFlowEnabled": True, "redirectUris": [f"{REDIRECT}*"]}).raise_for_status()

    # A sign-in kept on one pod, then one that hops: the same page must come back.
    with httpx.Client() as browser:
        action = login_form(ONE, browser)
        kept = submit(action, ONE, browser) if action else None
    with httpx.Client() as browser:
        action = login_form(ONE, browser)
        hopped = submit(action, TWO, browser) if action else None
    kept_fields = fields(kept.text) if kept is not None else []
    hopped_fields = fields(hopped.text) if hopped is not None else []
    check("a sign-in started on one pod continues on the other, as if it stayed",
          kept is not None and hopped is not None and hopped.status_code == kept.status_code
          and hopped_fields == kept_fields and "username" not in hopped_fields,
          f"kept {getattr(kept, 'status_code', None)} {kept_fields}; hopped {getattr(hopped, 'status_code', None)} {hopped_fields}")

    switched = dict(two.get(f"/users/{uid}").json(), enabled=False)
    one.put(f"/users/{uid}", json=switched).raise_for_status()
    check("a person switched off through one pod is switched off at once on the other",
          eventually(lambda: two.get(f"/users/{uid}").json().get("enabled") is False))

    one.delete(f"/users/{uid}")
    for old in one.get("/clients", params={"clientId": CLIENT_ID}).json():
        one.delete(f"/clients/{old['id']}")
    print(f"\n{sum(ok for _, ok, _ in results)}/{len(results)} checks passed")
    return 0 if all(ok for _, ok, _ in results) else 1


if __name__ == "__main__":
    sys.exit(main())
