"""dev/freeze.py against stand-ins for Keycloak's admin API and the API server (ci's suite)."""

from __future__ import annotations

import copy
import json
import sys
from pathlib import Path

import pytest
import yaml
from pytest_bdd import given, parsers, scenarios, then, when

scenarios("freeze.feature")

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "dev"))

import freeze  # noqa: E402

TUNNEL = f"/api/v1/namespaces/auth/services/{freeze.TUNNEL}"
SERVING = f"/api/v1/namespaces/auth/services/{freeze.SERVING}"
POLICY = f"/apis/networking.k8s.io/v1/namespaces/auth/networkpolicies/{freeze.POLICY}"


def form(name: str) -> dict:
    return yaml.safe_load((ROOT / "k8s" / "admin" / name).read_text())


class Keycloak:
    """The admin API's realm reads and writes; `keeps` = a write never drops an attribute."""

    def __init__(self):
        self.realms = {r: {"realm": r, "attributes": {"frontendUrl": ""}} for r in freeze.REALMS}
        self.keeps = False

    def send(self, method, path, body=None, **_):
        realm = path.rsplit("/", 1)[1]
        if method == "GET":
            return 200, copy.deepcopy(self.realms[realm])
        given = dict(body["attributes"])
        self.realms[realm]["attributes"] = {**self.realms[realm]["attributes"], **given} if self.keeps else given
        return 204, None


class Kube:
    def __init__(self):
        self.objects = {TUNNEL: {"spec": {"selector": dict(freeze.CLOSED_SELECTOR), "type": "NodePort"}},
                        SERVING: {"spec": {"selector": {"app": "keycloak", "sustenaut.eu/slot": "a"}}},
                        POLICY: {"metadata": {"name": "keycloak"}, "spec": form("keycloak-cluster.yaml")["spec"]}}
        self.refuse = set()

    def send(self, method, path, body=None, **_):
        if method == "GET":
            return 200, copy.deepcopy(self.objects[path])
        if path in self.refuse:
            return 403, "forbidden"
        self.objects[path] = body
        return 200, body


@pytest.fixture
def world() -> dict:
    return {"kc": Keycloak(), "kube": Kube(), "said": [], "code": None, "unreached": 0, "waits": []}


def run(world, mode: str, until: str | None = None):
    world["said"] = []
    out = world["said"].append
    if mode == "freeze":
        world["code"] = freeze.freeze(world["kc"], world["kube"], until, out=out)
    else:
        world["code"] = freeze.unfreeze(lambda: sign_in(world), world["kube"], out=out,
                                        sleep=world["waits"].append)


def sign_in(world):
    if world["unreached"]:
        world["unreached"] -= 1
        raise freeze.Unreachable("connection refused")
    return world["kc"]


@given(parsers.parse("Keycloak can't be reached for the first {tries:d} tries"))
def unreached(world, tries):
    world["unreached"] = tries


@then(parsers.parse("it waited {seconds:d} seconds {times:d} times"))
def waited(world, seconds, times):
    assert world["waits"] == [seconds] * times, world["waits"]


@given(parsers.parse('auth is frozen until "{until}"'))
def frozen_before(world, until):
    run(world, "freeze", until)
    assert world["code"] == 0, world["said"]


@given("the API server refuses to change NetworkPolicy keycloak")
def refuse_policy(world):
    world["kube"].refuse.add(POLICY)


@given("Keycloak keeps realm attributes left out of a write")
def keeps(world):
    world["kc"].keeps = True


@when(parsers.parse('auth is frozen until "{until}"'))
def do_freeze(world, until):
    run(world, "freeze", until)


@when("auth is unfrozen")
def do_unfreeze(world):
    run(world, "unfreeze")


def said_in_order(world, lines):
    at = 0
    for line in lines:
        found = next((i for i, s in enumerate(world["said"]) if i >= at and s.startswith(line)), None)
        assert found is not None, (line, world["said"])
        at = found + 1


@then(parsers.re(r'it says (?P<lines>".*")'))
def it_says(world, lines):
    said_in_order(world, [part.strip('" ') for part in lines.replace(" and ", ",").split('",')])


@then(parsers.parse("it exits {code:d}"))
def exits(world, code):
    assert world["code"] == code


@then(parsers.parse('every realm has sustenaut.frozen "{value}"'))
def every_realm(world, value):
    assert all(r["attributes"].get(freeze.ATTRIBUTE) == value for r in world["kc"].realms.values())


@then("every realm has sustenaut.frozen blank, which the extension reads as not frozen")
def every_realm_blank(world):
    every_realm(world, "")


@then("no realm has sustenaut.frozen")
def no_realm(world):
    assert all(freeze.ATTRIBUTE not in r["attributes"] for r in world["kc"].realms.values())
    assert all(r["attributes"].get("frontendUrl") == "" for r in world["kc"].realms.values())


@then("Service keycloak-admin selects no pod")
def tunnel_closed(world):
    selector = world["kube"].objects[TUNNEL]["spec"]["selector"]
    assert selector == freeze.CLOSED_SELECTOR and world["kube"].objects[TUNNEL]["spec"]["type"] == "NodePort"


@given(parsers.parse("Service keycloak serves slot {slot}"))
def serves(world, slot):
    world["kube"].objects[SERVING]["spec"]["selector"] = {"app": "keycloak", "sustenaut.eu/slot": slot}


@given(parsers.parse("Service keycloak selects {selector}"))
def serves_other(world, selector):
    world["kube"].objects[SERVING]["spec"]["selector"] = json.loads(selector)


@then(parsers.parse("Service keycloak-admin selects the Keycloak pods of slot {slot}, which Service keycloak serves"))
def tunnel_open(world, slot):
    assert world["kube"].objects[TUNNEL]["spec"]["selector"] == {"app": "keycloak", "sustenaut.eu/slot": slot}


@then(parsers.parse("NetworkPolicy keycloak is in its {which} form"))
def policy_form(world, which):
    name = {"frozen": "keycloak-frozen.yaml", "everyday": "keycloak-cluster.yaml"}[which]
    assert world["kube"].objects[POLICY]["spec"] == form(name)["spec"]


@when("the two forms of NetworkPolicy keycloak are read")
def read_forms(world):
    world["forms"] = {name: freeze.policy_spec(name) for name in ("keycloak-frozen.yaml", "keycloak-cluster.yaml")}


def rules(name: str, port: int) -> list:
    return [r for r in form(name)["spec"]["ingress"] if any(p["port"] == port for p in r["ports"])]


@then("the frozen form admits port 8080 only from Traefik in kube-system and pods labelled sustenaut/role freezer")
def frozen_http():
    (rule,) = rules("keycloak-frozen.yaml", 8080)
    assert rule["from"] == [
        {"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "kube-system"}},
         "podSelector": {"matchLabels": {"app.kubernetes.io/name": "traefik"}}},
        {"podSelector": {"matchLabels": {"sustenaut/role": "freezer"}}},
    ]


@then("the everyday form admits port 8080 only from Traefik in kube-system, pods of auth labelled sustenaut/role "
      "admin or freezer, and the engine's pod in convergence")
def everyday_http():
    (rule,) = rules("keycloak-cluster.yaml", 8080)
    assert rule["from"] == [
        {"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "kube-system"}},
         "podSelector": {"matchLabels": {"app.kubernetes.io/name": "traefik"}}},
        {"podSelector": {"matchExpressions": [{"key": "sustenaut/role", "operator": "In",
                                                "values": ["admin", "freezer"]}]}},
        {"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "convergence"}},
         "podSelector": {"matchLabels": {"app": "convergence-engine"}}},
    ]
    assert form("keycloak-cluster.yaml")["metadata"]["namespace"] == "auth"


@when("k8s/keycloak.yaml is read")
def read_deployed(world):
    docs = yaml.safe_load_all((Path(freeze.__file__).resolve().parent.parent / "k8s" / "keycloak.yaml").read_text())
    world["deployed"] = {d["metadata"]["name"]: d for d in docs if d and d["kind"] == "Service"}


@then("its Service keycloak-admin selects no pod, by the selector freeze.py closes it with")
def deployed_closed(world):
    service = world["deployed"]["keycloak-admin"]
    assert service["spec"]["selector"] == freeze.CLOSED_SELECTOR and service["spec"]["type"] == "NodePort"


@then("both forms admit port 9000 from anywhere")
def management():
    for name in ("keycloak-frozen.yaml", "keycloak-cluster.yaml"):
        assert any("from" not in r for r in rules(name, 9000)), name


@then("neither form admits ports 7800 and 57800")
def cluster_ports():
    for name in ("keycloak-frozen.yaml", "keycloak-cluster.yaml"):
        for port in (7800, 57800):
            assert rules(name, port) == [], name


@then("each slot's Keycloak admits ports 7800 and 57800 only from its own slot's Keycloak, in both forms")
def cluster_ports_per_slot():
    docs = list(yaml.safe_load_all((ROOT / "k8s" / "admin" / "keycloak-slots.yaml").read_text()))
    assert sorted(d["metadata"]["name"] for d in docs) == ["keycloak-cluster-a", "keycloak-cluster-b"]
    for doc in docs:
        slot = doc["metadata"]["name"][-1]
        own = {"app": "keycloak", "sustenaut.eu/slot": slot}
        assert doc["metadata"]["namespace"] == "auth" and doc["spec"]["podSelector"] == {"matchLabels": own}
        (rule,) = doc["spec"]["ingress"]
        assert rule["from"] == [{"podSelector": {"matchLabels": own}}]
        assert sorted(p["port"] for p in rule["ports"]) == [7800, 57800]
    # freeze.py swaps only NetworkPolicy keycloak, so these stay through a freeze.
    assert all(d["metadata"]["name"] != freeze.POLICY for d in docs)


@given("Service keycloak-admin selects no pod")
def tunnel_closed_before(world):
    world["kube"].objects[TUNNEL]["spec"]["selector"] = dict(freeze.CLOSED_SELECTOR)


@given("the API server refuses to change Service keycloak-admin")
def refuse_tunnel(world):
    world["kube"].refuse.add(TUNNEL)


@when("a window is opened")
def open_window(world):
    world["said"] = []
    world["code"] = freeze.window(world["kube"], "open", out=world["said"].append)


@when("the window is closed")
def close_window(world):
    world["said"] = []
    world["code"] = freeze.window(world["kube"], "close", out=world["said"].append)
