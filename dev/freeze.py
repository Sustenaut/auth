# /// script
# requires-python = ">=3.12"
# dependencies = ["pyyaml>=6"]
# ///
"""The admin freeze (two-slot deploy, step 2; keycloak-upgrade/step-2-freeze-spec.md): while auth is
being updated, nothing changes accounts, clients or permissions in it, and sign-in keeps working.
The convergence engine runs this in a Job in namespace auth (k8s/admin/freeze.yaml: service account
`freeze`, pods labelled sustenaut/role=freezer), from the recorder image built on main.

    freeze.py freeze --until 2026-12-21T13:45:00Z
    freeze.py unfreeze
    freeze.py window open | close

freeze, in this order (each step printed as `step: NAME done`):
  1. realms   the realm attribute sustenaut.frozen = the expected end, in every realm; the
              extension's own write paths refuse while it is there (Freeze.java)
  2. tunnel   Service keycloak-admin selects no pod, so the node port the admin console's SSH
              tunnel uses leads nowhere (a NetworkPolicy can't stop node-sourced traffic); it is
              closed by default, so this only makes sure
  3. network  NetworkPolicy keycloak takes its frozen form (k8s/admin/keycloak-frozen.yaml): 8080
              only from Traefik and from this Job's own pods, which closes the admin API to the
              callers its everyday form admits (the engine, its Fulfil Jobs, the realm job)
If a step fails, the steps already done are undone, last first, and it exits 1.

unfreeze undoes them, network first (the admin API must be open to remove the attribute),
whatever state it finds: each step is safe to run again. The network goes back to its everyday
form (k8s/admin/keycloak-cluster.yaml) and the tunnel stays closed, as it is by default. The network rule takes a moment to
reach the node's firewall, so a Keycloak that can't be reached right after it is tried again,
every WAIT seconds up to TRIES times, before the step fails. It removes the attribute; if Keycloak
keeps a removed attribute, it blanks it (the extension reads blank as not frozen) and says so.

Needs ADMIN_SECRET (the bootstrap client sustenaut-config's secret, from auth-secrets) and, for
the Kubernetes steps, the pod's own service account. KEYCLOAK_URL defaults to the in-cluster
Service. Prints no secret and no person's data. Exits 0 done, 1 failed, 2 usage.
window (auth admin closed by default, admin-closed-by-default-design.md) opens or closes only the
admin tunnel, for a person's time-boxed admin window: `open` points Service keycloak-admin at
the slot that serves (Service keycloak's live selector), `close` at none. Realms and network are left as they are; it needs no
ADMIN_SECRET. Its verdicts: "open" and "closed".

The engine (convergence-engine freezes.py) reads the last `verdict:` line, and only its first
word: "frozen" after freeze, "unfrozen" after unfreeze; any other first word is a failure.
"""

from __future__ import annotations

import argparse
import json
import os
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime
from pathlib import Path

import yaml

ATTRIBUTE = "sustenaut.frozen"
REALMS = ("sustenaut", "family", "team")
CLIENT_ID = "sustenaut-config"
NAMESPACE = "auth"
TUNNEL = "keycloak-admin"
POLICY = "keycloak"
# Service keycloak-admin's selector when closed, by default and while frozen: matches no pod (no
# pod carries this label). The engine (convergence-engine freezes.py CLOSED_KEY) reads a selector
# with this key as closed: rename it on both sides together.
CLOSED_SELECTOR = {"app": "keycloak", "sustenaut/admin-tunnel": "frozen"}
# A window opens the tunnel onto the Keycloak that serves: Service keycloak's live selector, the
# active slot (two-slot deploy, step 4). Never both slots, so a switch's standby is never reachable
# through the admin console.
SERVING = "keycloak"
SA = Path("/var/run/secrets/kubernetes.io/serviceaccount")
HERE = Path(__file__).resolve().parent
TRIES, WAIT = 12, 5
POLICIES = Path(os.environ.get("FREEZE_POLICIES", HERE.parent / "k8s" / "admin"))


class Failed(Exception):
    """A step that did not happen: what it was and what the server said (never a secret)."""


class Unreachable(Failed):
    """No answer at all: refused, timed out or no route (a network rule not yet in force)."""


class Http:
    """JSON over HTTP(S) with the standard library: the image carries no HTTP client package."""

    def __init__(self, base: str, token: str | None = None, ca: str | None = None):
        self.base, self.token = base.rstrip("/"), token
        self.context = ssl.create_default_context(cafile=ca) if ca else None

    def send(self, method: str, path: str, body=None, content_type: str = "application/json", form: bool = False):
        data = None
        headers = {"Accept": "application/json"}
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        if body is not None:
            data = urllib.parse.urlencode(body).encode() if form else json.dumps(body).encode()
            headers["Content-Type"] = "application/x-www-form-urlencoded" if form else content_type
        request = urllib.request.Request(self.base + path, data=data, method=method, headers=headers)
        try:
            with urllib.request.urlopen(request, timeout=30, context=self.context) as answer:
                raw = answer.read()
                return answer.status, (json.loads(raw) if raw else None)
        except urllib.error.HTTPError as e:
            return e.code, e.read()[:300].decode(errors="replace")
        except (urllib.error.URLError, TimeoutError, OSError) as e:
            raise Unreachable(f"{method} {path}: {e}") from None


def keycloak(url: str, secret: str) -> Http:
    """The admin API, signed in as the bootstrap client (it holds kc-admin-api)."""
    status, answer = Http(url).send("POST", "/realms/master/protocol/openid-connect/token", {
        "grant_type": "client_credentials", "client_id": CLIENT_ID, "client_secret": secret,
        "scope": "kc-admin-api"}, form=True)
    if status != 200 or not isinstance(answer, dict) or "access_token" not in answer:
        raise Failed(f"sign-in as {CLIENT_ID}: {status}")
    return Http(url, answer["access_token"])


def kubernetes() -> Http:
    """The API server, as the pod's own service account (k8s/admin/freeze.yaml's Role)."""
    host, port = os.environ.get("KUBERNETES_SERVICE_HOST"), os.environ.get("KUBERNETES_SERVICE_PORT", "443")
    if not host:
        raise Failed("not in a pod: no KUBERNETES_SERVICE_HOST")
    return Http(f"https://{host}:{port}", (SA / "token").read_text().strip(), str(SA / "ca.crt"))


def policy_spec(name: str) -> dict:
    """The spec of NetworkPolicy keycloak as a file of this repository holds it."""
    document = yaml.safe_load((POLICIES / name).read_text())
    if document.get("kind") != "NetworkPolicy" or document["metadata"]["name"] != POLICY:
        raise Failed(f"{name} is not NetworkPolicy {POLICY}")
    return document["spec"]


# The steps. Each is safe to run again and states what it found.

def set_realms(kc: Http, until: str | None) -> str:
    """sustenaut.frozen = until in every realm; until None removes it (or blanks it, see above)."""
    blanked = []
    for realm in REALMS:
        status, rep = kc.send("GET", f"/admin/realms/{realm}")
        if status != 200:
            raise Failed(f"read realm {realm}: {status}")
        attributes = dict(rep.get("attributes") or {})
        if until is None:
            attributes.pop(ATTRIBUTE, None)
        else:
            attributes[ATTRIBUTE] = until
        status, said = kc.send("PUT", f"/admin/realms/{realm}", {"attributes": attributes})
        if status not in (200, 204):
            raise Failed(f"write realm {realm}: {status} {said}")
        if until is None:
            status, rep = kc.send("GET", f"/admin/realms/{realm}")
            if status == 200 and (rep.get("attributes") or {}).get(ATTRIBUTE):
                attributes[ATTRIBUTE] = ""
                status, said = kc.send("PUT", f"/admin/realms/{realm}", {"attributes": attributes})
                if status not in (200, 204):
                    raise Failed(f"blank realm {realm}: {status} {said}")
                blanked.append(realm)
    return f"blanked in {', '.join(blanked)} (Keycloak kept the key)" if blanked else ""


def set_tunnel(kube: Http, selector: dict) -> str:
    path = f"/api/v1/namespaces/{NAMESPACE}/services/{TUNNEL}"
    status, service = kube.send("GET", path)
    if status != 200:
        raise Failed(f"read Service {TUNNEL}: {status}")
    service["spec"]["selector"] = selector
    status, said = kube.send("PUT", path, service)
    if status != 200:
        raise Failed(f"write Service {TUNNEL}: {status} {said}")
    return ""


def set_network(kube: Http, spec: dict) -> str:
    path = f"/apis/networking.k8s.io/v1/namespaces/{NAMESPACE}/networkpolicies/{POLICY}"
    status, policy = kube.send("GET", path)
    if status != 200:
        raise Failed(f"read NetworkPolicy {POLICY}: {status}")
    policy["spec"] = spec
    status, said = kube.send("PUT", path, policy)
    if status != 200:
        raise Failed(f"write NetworkPolicy {POLICY}: {status} {said}")
    return ""


def freeze(kc: Http, kube: Http, until: str, out=print) -> int:
    frozen_spec, open_spec = policy_spec("keycloak-frozen.yaml"), policy_spec("keycloak-cluster.yaml")
    steps = [
        ("realms", lambda: set_realms(kc, until), lambda: set_realms(kc, None)),
        ("tunnel", lambda: set_tunnel(kube, CLOSED_SELECTOR), lambda: set_tunnel(kube, CLOSED_SELECTOR)),
        ("network", lambda: set_network(kube, frozen_spec), lambda: set_network(kube, open_spec)),
    ]
    done = []
    for name, do, undo in steps:
        try:
            note = do()
        except Failed as e:
            out(f"step: {name} failed: {e}")
            for undone, back in reversed(done):
                try:
                    back()
                    out(f"undo: {undone} done")
                except Failed as e2:
                    out(f"undo: {undone} failed: {e2}")
            out("verdict: not frozen")
            return 1
        out(f"step: {name} done" + (f" ({note})" if note else ""))
        done.append((name, undo))
    out(f"verdict: frozen until {until}")
    return 0


def reached(step, out=print, sleep=time.sleep):
    """step() once Keycloak answers: an Unreachable is tried again, up to TRIES times."""
    for attempt in range(1, TRIES + 1):
        try:
            return step()
        except Unreachable as e:
            if attempt == TRIES:
                raise
            out(f"wait: keycloak not reached ({e}), trying again in {WAIT} s")
            sleep(WAIT)


def unfreeze(kc_open, kube: Http, out=print, sleep=time.sleep) -> int:
    """kc_open: signs in to the admin API, called once the network is open again."""
    try:
        set_network(kube, policy_spec("keycloak-cluster.yaml"))
        out("step: network done")
        set_tunnel(kube, CLOSED_SELECTOR)  # closed by default: a window opens it, never an unfreeze
        out("step: tunnel done")
        note = reached(lambda: set_realms(kc_open(), None), out, sleep)
        out("step: realms done" + (f" ({note})" if note else ""))
    except Failed as e:
        out(f"step failed: {e}")
        out("verdict: still frozen in part: run unfreeze again")
        return 1
    out("verdict: unfrozen")
    return 0


def serving(kube: Http) -> dict:
    """Service keycloak's live selector: the slot that serves."""
    status, service = kube.send("GET", f"/api/v1/namespaces/{NAMESPACE}/services/{SERVING}")
    if status != 200:
        raise Failed(f"read Service {SERVING}: {status}")
    selector = (service.get("spec") or {}).get("selector") or {}
    if selector.get("app") != "keycloak":
        raise Failed(f"Service {SERVING} selects {selector}, not Keycloak's pods")
    return dict(selector)


def window(kube: Http, mode: str, out=print) -> int:
    """The admin tunnel alone: open onto the serving slot for a person's window, or closed again."""
    try:
        set_tunnel(kube, serving(kube) if mode == "open" else CLOSED_SELECTOR)
    except Failed as e:
        out(f"step: tunnel failed: {e}")
        out(f"verdict: not {'opened' if mode == 'open' else 'closed'}")
        return 1
    out("step: tunnel done")
    out(f"verdict: {'open' if mode == 'open' else 'closed'}")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = parser.add_subparsers(dest="mode", required=True)
    ask = sub.add_parser("freeze")
    ask.add_argument("--until", required=True, help="the expected end, ISO-8601 UTC (2026-12-21T13:45:00Z)")
    sub.add_parser("unfreeze")
    sub.add_parser("window").add_argument("action", choices=("open", "close"))
    args = parser.parse_args(argv)
    if args.mode == "window":
        try:
            return window(kubernetes(), args.action)
        except Failed as e:
            print(f"verdict: nothing done: {e}")
            return 1
    url = os.environ.get("KEYCLOAK_URL", "http://keycloak.auth.svc.cluster.local:8080")
    secret = os.environ.get("ADMIN_SECRET", "")
    if not secret:
        print("ADMIN_SECRET is not set", file=sys.stderr)
        return 2
    try:
        if args.mode == "freeze":
            try:
                if not args.until.endswith("Z"):
                    raise ValueError
                datetime.fromisoformat(args.until)
            except ValueError:
                print("--until must be an ISO-8601 UTC time ending in Z", file=sys.stderr)
                return 2
            return freeze(keycloak(url, secret), kubernetes(), args.until)
        return unfreeze(lambda: keycloak(url, secret), kubernetes())
    except Failed as e:
        print(f"verdict: nothing done: {e}")
        return 1


if __name__ == "__main__":
    sys.exit(main())
