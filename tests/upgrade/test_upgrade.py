"""Steps for features/upgrade.feature, against the local compose stack: started by auth-proofs'
upgrade job from main's tree (AUTH_UPGRADE_FROM), with main's images, then switched to this
branch's images (tagged :candidate) by the When.

Run by hand, from a clone of this branch:

  git worktree add ../auth-main origin/main
  cp .env ../auth-main/ && cp -r dev/.pki ../auth-main/dev/        # one .env, one test PKI
  (cd ../auth-main && docker compose build && docker compose up -d && uv run dev/prove.py)
  docker compose build && for s in keycloak realm; do docker tag sustenaut-auth-$s:latest sustenaut-auth-$s:candidate; done
  # ...and main's images back under :latest before the scenario starts:
  (cd ../auth-main && docker compose build)
  cd tests && AUTH_UPGRADE_FROM=../../auth-main ../.upgrade-venv/bin/python -m pytest -q upgrade
"""

from __future__ import annotations

import base64
import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path

import httpx
import pytest
import state
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
from playwright.sync_api import sync_playwright
from pytest_bdd import given, scenarios, then, when

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "dev"))
sys.path.insert(0, str(ROOT))
import prove  # noqa: E402  (its callback servers on 8099 and 8098 start here)
import prove_family as pf  # noqa: E402
import prove_team as pt  # noqa: E402
from wallet import Person, Wallet  # noqa: E402

scenarios("upgrade.feature")

MAIN = Path(os.environ.get("AUTH_UPGRADE_FROM", ROOT.parent / "auth-main")).resolve()
REALMS = ["sustenaut", "family", "team"]
MEMBER = "upgrade.team@example.org"
HOLDER = Person("EE-49003030000", "Liis", "Kask")
SERVICES = {"keycloak": "sustenaut-auth-keycloak", "realm": "sustenaut-auth-realm"}
STAND_INS = ("ns1", "trustlist", "hooks")
STARTED = re.compile(r"Keycloak [\d.]+.* started in")


def keycloak_version(tree: Path) -> str:
    """The Keycloak a tree's Dockerfile builds on."""
    return re.search(r"^ARG KEYCLOAK_VERSION=(\S+)$", (tree / "Dockerfile").read_text(), re.M).group(1)


def compose(*args: str, check: bool = True) -> subprocess.CompletedProcess:
    """docker compose in this branch's tree (the project's name, sustenaut-auth, is the same in main's)."""
    run = subprocess.run(["docker", "compose", *args], cwd=ROOT, capture_output=True, text=True, check=False)
    if check and run.returncode:
        raise AssertionError(f"docker compose {' '.join(args)}: exit {run.returncode}\n{run.stderr[-2000:]}")
    return run


def migrated_to() -> str:
    """The newest model version Keycloak's database records (its MIGRATION_MODEL table)."""
    return compose("exec", "-T", "db", "psql", "-U", "keycloak", "-d", "keycloak", "-tA", "-c",
                   "select version from migration_model order by update_time desc, version desc limit 1").stdout.strip()


def keycloak_said(event: str) -> str:
    """Keycloak's log lines for an event type (its event log names the reason for a refusal)."""
    log = compose("logs", "--no-color", "--tail", "2000", "keycloak", check=False).stdout
    return "\n".join(line for line in log.splitlines() if event in line)[-3000:]


def wait_until_up(timeout: float = 300) -> None:
    end = time.time() + timeout
    while time.time() < end:
        try:
            if httpx.get(f"{pf.KC}/realms/master", timeout=5).status_code == 200:
                return
        except httpx.HTTPError:
            pass
        time.sleep(2)
    raise AssertionError(f"Keycloak did not answer within {timeout:.0f} s:\n{compose('logs', '--tail', '80', 'keycloak').stdout}")


def b64(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def verifies(token: str, jwks: dict) -> bool:
    """A JWT's signature, by the key its header names, among jwks (RS256 or ES256)."""
    head, body, signature = token.split(".")
    header = json.loads(b64(head))
    key = next((k for k in jwks["keys"] if k.get("kid") == header.get("kid")), None)
    if key is None:
        return False
    signed, sig = f"{head}.{body}".encode(), b64(signature)
    try:
        if header["alg"] == "RS256":
            public = rsa.RSAPublicNumbers(int.from_bytes(b64(key["e"]), "big"), int.from_bytes(b64(key["n"]), "big")).public_key()
            public.verify(sig, signed, padding.PKCS1v15(), hashes.SHA256())
        elif header["alg"] == "ES256":
            public = ec.EllipticCurvePublicNumbers(int.from_bytes(b64(key["x"]), "big"), int.from_bytes(b64(key["y"]), "big"),
                                                   ec.SECP256R1()).public_key()
            public.verify(encode_dss_signature(int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:], "big")),
                          signed, ec.ECDSA(hashes.SHA256()))
        else:
            raise AssertionError(f"no check for {header['alg']} here yet")
    except (InvalidSignature, ValueError):  # a wrong signature, or a key of the wrong shape
        return False
    return True


def admin_auth() -> httpx.Auth:
    return pf._AdminToken()


# ---- fixtures -----------------------------------------------------------------------------


@pytest.fixture(scope="module")
def browser():
    with sync_playwright() as pw:
        chrome = pw.chromium.launch(channel=os.environ.get("PW_CHANNEL", "chrome"),
                                    args=["--host-resolver-rules=MAP opportunity.sustenaut.eu ~NOTFOUND"])
        yield chrome
        chrome.close()


@pytest.fixture(scope="module")
def world():
    """What the scenario keeps across the upgrade."""
    prove.OUT.mkdir(parents=True, exist_ok=True)
    return {}


# ---- given --------------------------------------------------------------------------------


@given("the stack runs main's Keycloak, with main's proofs run on it")
def main_stack(world):
    expected = keycloak_version(MAIN)
    with httpx.Client(base_url=f"{pf.KC}/admin", auth=admin_auth(), timeout=30) as api:
        running = api.get("/serverinfo").raise_for_status().json()["systemInfo"]["version"]
        users = {realm: api.get(f"/realms/{realm}/users/count").raise_for_status().json() for realm in REALMS}
    assert running == expected, f"the stack runs Keycloak {running}, main's Dockerfile says {expected}"
    assert all(users.values()), f"main's proofs left no accounts in some realm: {users}"
    world["from"] = running
    print(f"main's Keycloak {running}, accounts {users}")


@given("a wallet holds a member credential for a new account in the sustenaut realm")
def wallet_member(browser, world):
    wallet = Wallet(HOLDER)
    first = prove.sign_in(browser, wallet, "upgrade-pid")
    assert "id_token" in first and first.get("offered"), f"no account or no member credential: {first.get('error')}"
    world["wallet"], world["holder"] = wallet, prove.sub_of(first)
    world["tokens"] = [("sustenaut", first["access_token"]), ("sustenaut", first["id_token"])]
    first["context"].close()


@given("a team member has set up a passkey on their phone, and signed in with it")
def passkey(browser, world):
    with httpx.Client(base_url=f"{pf.KC}/admin/realms/team", auth=admin_auth(), timeout=30) as api:
        if not pt.user(api, MEMBER):
            api.post("/users", json={"username": MEMBER, "email": MEMBER, "emailVerified": True,
                                     "enabled": True}).raise_for_status()
        uid = pt.user(api, MEMBER)["id"]
        before = len([m for m in pf.mails_to(MEMBER) if m["Subject"].startswith("Your invitation")])
        api.put(f"/users/{uid}/execute-actions-email", params={"client_id": "app-registration", "lifespan": 3600},
                json=["webauthn-register-passwordless"]).raise_for_status()
    mail = pf.wait_for_mail(MEMBER, "Your invitation", before)
    assert mail, "no invitation arrived"
    link = re.search("(" + re.escape(pf.KC) + r"/realms/team/login-actions/action-token\S+)", mail["Text"]).group(1)
    context, _, page = pt.phone(browser)
    page.goto(link)
    page.click("text=Start")
    page.wait_for_selector("#registerWebAuthn")
    page.click("#registerWebAuthn")
    page.wait_for_selector("text=Your passkey is ready", timeout=20000)
    context.clear_cookies()
    site = pt.StorageSignIn(context)
    site.start(page)
    tokens = site.tokens(page)
    assert tokens, "the passkey did not sign in"
    world.update(member=uid, phone=(context, page), offline=tokens)
    world["tokens"] += [("team", tokens["access_token"]), ("team", tokens["id_token"])]


@given('the team member holds an offline token from "storage-cli"')
def offline_token(world):
    claims = pt.jwt_claims(world["offline"]["refresh_token"])
    assert claims.get("typ") == "Offline", f"the refresh token is {claims.get('typ')}, not an offline token"
    # It refreshes on main's Keycloak too: a refusal after the upgrade is then the upgrade's.
    answer = pt.storage_refreshed(world["offline"])
    assert answer.status_code == 200, f"refresh refused before the upgrade: {answer.status_code} {answer.text[:300]}"


@given("what the realms hold is recorded")
def recorded(world):
    world["before"] = state.record(pf.KC, admin_auth(), REALMS)
    world["jwks"] = {r: httpx.get(f"{pf.KC}/realms/{r}/protocol/openid-connect/certs").json() for r in REALMS}


# ---- when ---------------------------------------------------------------------------------


@when("Keycloak is replaced by this branch's image on the same database")
def replaced(world):
    for image in SERVICES.values():
        subprocess.run(["docker", "tag", f"{image}:candidate", f"{image}:latest"], check=True)
    world["swapped"] = time.time()
    compose("stop", "keycloak")
    # As the deploy does: the new image on the old volume, the database left running. The
    # stand-ins that mount files from a tree (the nameserver's zones, the trust list, the hooks)
    # move to this branch's tree too, where this branch's proofs write their records.
    compose("up", "-d", "--no-build", "--no-deps", "--force-recreate", "keycloak", *STAND_INS)
    wait_until_up()


@when("the realm job applies this branch's realms")
def realm_job():
    # As production's realm job runs it (k8s/realm-job.yaml): remote state on, so it removes only
    # what it made itself. The compose default (off, for two files in one realm) would delete
    # every component a changed realm file does not name, the realm's generated keys included.
    run = compose("run", "--rm", "--no-deps", "-e", "IMPORT_REMOTESTATE_ENABLED=true", "-e", "IMPORT_MANAGED_CLIENT=full",
                  "-e", "IMPORT_FILES_LOCATIONS=/config/sustenaut.json,/config/family.json,/config/team.json",
                  "realm", check=False)
    assert run.returncode == 0, f"the realm job failed (exit {run.returncode}):\n{(run.stdout + run.stderr)[-3000:]}"


# ---- then ---------------------------------------------------------------------------------


@then("the server runs this branch's Keycloak version, and the database was migrated to it")
def migrated(world):
    expected = keycloak_version(ROOT)
    with httpx.Client(base_url=f"{pf.KC}/admin", auth=admin_auth(), timeout=30) as api:
        running = api.get("/serverinfo").raise_for_status().json()["systemInfo"]["version"]
    database = migrated_to()
    print(f"Keycloak {world['from']} -> {running}; the database's model is {database}")
    assert running == expected, f"the server runs {running}, this branch's Dockerfile says {expected}"
    assert database == expected, f"the database's model is {database!r}, not {expected}"


@then("Keycloak started without errors")
def started_clean(world):
    since = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(world["swapped"] - 1))
    log = compose("logs", "--no-color", "--since", since, "keycloak").stdout
    start = []
    for line in log.splitlines():
        start.append(line)
        if STARTED.search(line):
            break
    else:
        raise AssertionError("no 'started in' line since the swap:\n" + "\n".join(log.splitlines()[-60:]))
    errors = [line for line in start if re.search(r"\bERROR\b", line)]
    assert not errors, "Keycloak logged errors while it started:\n" + "\n".join(errors[:40])


@then("nothing that was recorded changed or vanished")
def nothing_lost(world):
    after = state.record(pf.KC, admin_auth(), REALMS)
    lost = state.vanished_or_changed(world["before"], after)
    assert not lost, f"{len(lost)} things changed or vanished in the upgrade:\n" + "\n".join(lost[:80])


@then("the team member's browser is still signed in")
def still_signed_in(world):
    context, page = world["phone"]
    site = pt.StorageSignIn(context)
    site.start(page)
    tokens = site.tokens(page, wait=10)
    assert tokens, "the browser's session did not survive: Keycloak asked again"
    assert pt.jwt_claims(tokens["access_token"])["sub"] == world["member"]


@then("the team member signs in with their passkey, to the same account")
def passkey_again(world):
    context, page = world["phone"]
    context.clear_cookies()
    site = pt.StorageSignIn(context)
    site.start(page)
    tokens = site.tokens(page)
    assert tokens, "the passkey made before the upgrade no longer signs in"
    assert pt.jwt_claims(tokens["access_token"])["sub"] == world["member"]
    context.close()


@then("the offline token still refreshes, for the same account")
def offline_refreshes(world):
    answer = pt.storage_refreshed(world["offline"])
    if answer.status_code != 200:
        header = json.loads(b64(world["offline"]["refresh_token"].split(".")[0]))
        with httpx.Client(base_url=f"{pf.KC}/admin/realms/team", auth=admin_auth(), timeout=30) as api:
            keys = [{k: key.get(k) for k in ("kid", "algorithm", "providerId", "status")}
                    for key in api.get("/keys").json()["keys"]]
        before = [{k: key.get(k) for k in ("kid", "algorithm", "providerId")} for key in world["before"]["team"]["keys"]]
        raise AssertionError(f"refresh refused: {answer.status_code} {answer.text[:300]}\nthe token's header: {header}\n"
                             f"the team realm's keys before the upgrade: {before}\nand now: {keys}\n"
                             + keycloak_said("REFRESH_TOKEN"))
    assert pt.jwt_claims(answer.json()["access_token"])["sub"] == world["member"]


@then("the wallet signs in with its member credential, to the same account")
def wallet_again(browser, world):
    again = prove.sign_in(browser, world["wallet"], "upgrade-member", profile="member")
    assert prove.sub_of(again) == world["holder"], f"sub {prove.sub_of(again)}, {again.get('error', '')}"
    again["context"].close()


@then("the tokens issued before the upgrade still verify against the realms' keys")
def tokens_verify(world):
    jwks = {r: httpx.get(f"{pf.KC}/realms/{r}/protocol/openid-connect/certs").json() for r in REALMS}
    failed = [f"{realm}: kid {json.loads(b64(token.split('.')[0])).get('kid')}"
              for realm, token in world["tokens"] if not verifies(token, jwks[realm])]
    assert not failed, "signed before the upgrade, no longer verifiable: " + ", ".join(failed)
