# /// script
# requires-python = ">=3.12"
# dependencies = ["httpx>=0.28", "cryptography>=44"]
# ///
"""The slot switch's own steps (two-slot deploy, step 4: keycloak-upgrade/step-4-switch-spec.md and
step-4-4-build-plan.md). The convergence engine (switches.py) runs each in a Job in namespace auth,
from the recorder image built on main, as service account `switch` (k8s/admin/switch.yaml), its pods
labelled sustenaut/role=freezer so that the frozen NetworkPolicy keycloak admits them.

    switch.py scale keycloak|postgres SLOT REPLICAS [--wait SECONDS]
    switch.py judge --serving SLOT --candidate SLOT [--version V]
    switch.py serve SLOT
    switch.py archive SLOT

scale    sets the replicas of SLOT's Keycloak (Deployment keycloak-a/-b) or PostgreSQL (StatefulSet
         postgres/postgres-b) through the scale subresource, then waits until that many are ready
         (or, for 0, until none is left). Verdict "scaled".
judge    records both slots' Keycloak through their own Services (http://keycloak-SLOT:8080), at
         the same moment, as the bootstrap client sustenaut-config (ADMIN_SECRET), and passes
         when: nothing the serving slot holds vanished or changed in the candidate (fields a sign-in
         changes are left out, see LOGIN), the candidate's server version is V (when given), and
         the candidate's JWKS holds every key id the serving slot's holds, in every realm (a token
         issued before the switch verifies after it). Records never leave the Job: they hold real
         people. It prints paths and ids only (compare.py's private form). Verdict "passed", or
         "failed: ..." with how many lines.
serve    points Service keycloak at SLOT's Keycloak and reads it back. Verdict "serving SLOT".
archive  sets ConfigMap slot's `active` to SLOT (only that slot's PostgreSQL archives, pg-backup's
         wal-push-active) and reads it back. Verdict "archiving SLOT".

Each step is safe to run again. Prints no secret and no person's data. The engine reads the last
`verdict:` line and only its first word. Exits 0 done, 1 failed, 2 usage.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from pathlib import Path
from typing import Any, Callable

HERE = Path(__file__).resolve().parent
for where in (HERE, HERE.parent / "tests" / "upgrade"):  # the image has them side by side; the repository doesn't
    if (where / "compare.py").exists() and str(where) not in sys.path:
        sys.path.insert(0, str(where))

from compare import vanished_or_changed  # noqa: E402
from freeze import NAMESPACE, CLIENT_ID, Failed, Http, kubernetes  # noqa: E402

REALMS = ("sustenaut", "family", "team")
SLOT_KEY = "sustenaut.eu/slot"
SERVICE = "keycloak"
CONFIGMAP, CONFIGMAP_KEY = "slot", "active"
# Each slot's objects (dev/active_slot.py names the same): the switch account may touch these alone.
OBJECTS = {"a": {"keycloak": ("deployments", "keycloak-a"), "postgres": ("statefulsets", "postgres")},
           "b": {"keycloak": ("deployments", "keycloak-b"), "postgres": ("statefulsets", "postgres-b")}}
EVERY = 5  # seconds between looks while waiting
# What a sign-in changes, so a person signing in to the serving slot while the standby is being
# seeded and judged is not a difference: session counts, and a passkey's signature counter
# inside its credentialData. The freeze's own realm flag is left out too: the realm job, run on
# the candidate, may drop it, and the unfreeze clears it on the new slot anyway.
LOGIN = ("sessions", "offlineSessions")
FLAG = "sustenaut.frozen"


def slot(value: str) -> str:
    if value not in OBJECTS:
        raise argparse.ArgumentTypeError(f"{value!r} is not a slot (a or b)")
    return value


# --- scale, serve, archive: the API server, as the pod's own service account


def _object(kind: str, name: str) -> str:
    return f"/apis/apps/v1/namespaces/{NAMESPACE}/{kind}/{name}"


def scale(kube: Http, what: str, at: str, replicas: int, wait: float, out=print,
          sleep: Callable[[float], None] = time.sleep, clock: Callable[[], float] = time.monotonic) -> int:
    kind, name = OBJECTS[at][what]
    status, said = kube.send("PATCH", _object(kind, name) + "/scale", {"spec": {"replicas": replicas}},
                             content_type="application/merge-patch+json")
    if status != 200:
        raise Failed(f"scale {kind}/{name} to {replicas}: {status} {said}")
    out(f"step: {name} asked for {replicas}")
    end = clock() + wait
    while True:
        status, found = kube.send("GET", _object(kind, name))
        if status != 200:
            raise Failed(f"read {kind}/{name}: {status}")
        st = found.get("status") or {}
        ready, running = int(st.get("readyReplicas") or 0), int(st.get("replicas") or 0)
        if (replicas == 0 and running == 0) or (replicas > 0 and ready >= replicas and running == replicas):
            out(f"step: {name} has {ready} ready")
            out(f"verdict: scaled {name} to {replicas}")
            return 0
        if clock() >= end:
            out(f"verdict: not scaled: {name} has {ready} ready of {running} after {int(wait)} s")
            return 1
        sleep(EVERY)


def serve(kube: Http, at: str, out=print) -> int:
    path = f"/api/v1/namespaces/{NAMESPACE}/services/{SERVICE}"
    wanted = {"app": "keycloak", SLOT_KEY: at}
    status, said = kube.send("PATCH", path, {"spec": {"selector": wanted}},
                             content_type="application/merge-patch+json")
    if status != 200:
        raise Failed(f"patch Service {SERVICE}: {status} {said}")
    status, service = kube.send("GET", path)
    found = ((service or {}).get("spec") or {}).get("selector") if status == 200 else None
    if found != wanted:
        out(f"verdict: not serving {at}: Service {SERVICE} reads {found}")
        return 1
    out(f"step: Service {SERVICE} selects slot {at}")
    out(f"verdict: serving {at}")
    return 0


def archive(kube: Http, at: str, out=print) -> int:
    path = f"/api/v1/namespaces/{NAMESPACE}/configmaps/{CONFIGMAP}"
    status, said = kube.send("PATCH", path, {"data": {CONFIGMAP_KEY: at}},
                             content_type="application/merge-patch+json")
    if status != 200:
        raise Failed(f"patch ConfigMap {CONFIGMAP}: {status} {said}")
    status, found = kube.send("GET", path)
    value = ((found or {}).get("data") or {}).get(CONFIGMAP_KEY) if status == 200 else None
    if value != at:
        out(f"verdict: not archiving {at}: ConfigMap {CONFIGMAP} reads {value!r}")
        return 1
    out(f"step: ConfigMap {CONFIGMAP} names slot {at}")
    out(f"verdict: archiving {at}")
    return 0


# --- judge: both slots' Keycloak, recorded at once


def url_of(at: str) -> str:
    return f"http://{OBJECTS[at]['keycloak'][1]}.{NAMESPACE}.svc.cluster.local:8080"


def without_login(value: Any) -> Any:
    """A record with what a sign-in changes taken out (LOGIN, a passkey's counter, the freeze flag)."""
    if isinstance(value, list):
        return [without_login(v) for v in value]
    if not isinstance(value, dict):
        return value
    out = {}
    for key, v in value.items():
        if key in LOGIN:
            continue
        if key == "credentialData" and isinstance(v, str):
            try:
                data = json.loads(v)
            except ValueError:
                data = None
            if isinstance(data, dict):
                data.pop("counter", None)
                v = json.dumps(data, sort_keys=True)
        if key == "attributes" and isinstance(v, dict):
            v = {k: a for k, a in v.items() if k != FLAG}
        out[key] = without_login(v)
    return out


def kids(jwks: Any) -> set[str]:
    return {str(k.get("kid")) for k in (jwks or {}).get("keys", []) if isinstance(k, dict) and k.get("kid")}


class Reader:
    """One slot's Keycloak, read through its admin API as the bootstrap client (state.record's reads)."""

    def __init__(self, url: str, secret: str):
        self.url, self.secret = url, secret

    def record(self) -> dict:
        import httpx

        import state

        secret, self_url = self.secret, self.url

        class Auth(httpx.Auth):
            token = None

            def fetch(self) -> str:
                answer = httpx.post(f"{self_url}/realms/master/protocol/openid-connect/token", timeout=30, data={
                    "grant_type": "client_credentials", "client_id": CLIENT_ID, "client_secret": secret,
                    "scope": "kc-admin-api"})
                if answer.status_code != 200:
                    raise Failed(f"sign-in as {CLIENT_ID} at {self_url}: {answer.status_code}")
                return answer.json()["access_token"]

            def auth_flow(self, request):
                self.token = self.token or self.fetch()
                request.headers["Authorization"] = f"Bearer {self.token}"
                response = yield request
                if response.status_code == 401:
                    self.token = self.fetch()
                    request.headers["Authorization"] = f"Bearer {self.token}"
                    yield request

        auth = Auth()
        try:
            info = httpx.get(f"{self.url}/admin/serverinfo", auth=auth, timeout=60)
            info.raise_for_status()
            realms = state.record(self.url, auth, list(REALMS))
            jwks = {r: httpx.get(f"{self.url}/realms/{r}/protocol/openid-connect/certs", timeout=30).json()
                    for r in REALMS}
        except httpx.HTTPError as e:
            raise Failed(f"read {self.url}: {type(e).__name__}") from None
        return {"version": info.json()["systemInfo"]["version"], "realms": realms, "jwks": jwks}


def judge(serving: Any, candidate: Any, version: str | None, out=print) -> int:
    """serving, candidate: Readers (anything with record())."""
    before, after = serving.record(), candidate.record()
    out(f"step: recorded the serving slot (Keycloak {before['version']}) and the candidate "
        f"(Keycloak {after['version']})")
    problems = []
    lines = vanished_or_changed(without_login(before["realms"]), without_login(after["realms"]), private=True)
    for line in lines[:50]:
        out(f"changed: {line}")
    if lines:
        problems.append(f"{len(lines)} vanished or changed")
    if version and after["version"] != version:
        problems.append(f"the candidate runs Keycloak {after['version']}, not {version}")
    for realm in REALMS:
        missing = kids(before["jwks"].get(realm)) - kids(after["jwks"].get(realm))
        if missing:
            problems.append(f"realm {realm}'s JWKS lacks {len(missing)} key id(s) the serving slot signs with")
    if problems:
        out(f"verdict: failed: {'; '.join(problems)}")
        return 1
    out("step: nothing vanished or changed, every key id is there")
    out("verdict: passed")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="switch.py", description=__doc__.split("\n\n")[0])
    sub = parser.add_subparsers(dest="mode", required=True)
    s = sub.add_parser("scale")
    s.add_argument("what", choices=("keycloak", "postgres"))
    s.add_argument("slot", type=slot)
    s.add_argument("replicas", type=int, choices=(0, 1))
    s.add_argument("--wait", type=float, default=600.0, help="seconds to wait for it (default 600)")
    j = sub.add_parser("judge")
    j.add_argument("--serving", type=slot, required=True)
    j.add_argument("--candidate", type=slot, required=True)
    j.add_argument("--version", help="the Keycloak version the candidate must run")
    sub.add_parser("serve").add_argument("slot", type=slot)
    sub.add_parser("archive").add_argument("slot", type=slot)
    args = parser.parse_args(argv)
    try:
        if args.mode == "judge":
            if args.serving == args.candidate:
                print("--serving and --candidate name the same slot", file=sys.stderr)
                return 2
            secret = os.environ.get("ADMIN_SECRET", "")
            if not secret:
                print("ADMIN_SECRET is not set", file=sys.stderr)
                return 2
            return judge(Reader(url_of(args.serving), secret), Reader(url_of(args.candidate), secret), args.version)
        kube = kubernetes()
        if args.mode == "scale":
            return scale(kube, args.what, args.slot, args.replicas, args.wait)
        return (serve if args.mode == "serve" else archive)(kube, args.slot)
    except Failed as e:
        print(f"verdict: nothing done: {e}")
        return 1


if __name__ == "__main__":
    sys.exit(main())
