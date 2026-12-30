"""dev/switch.py against stand-ins for the API server and both slots' Keycloak (ci's suite)."""

from __future__ import annotations

import copy
import json
import sys
from pathlib import Path

import pytest
from pytest_bdd import given, parsers, scenarios, then, when

scenarios("switch.feature")

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "dev"))

import switch  # noqa: E402

NS = "/api/v1/namespaces/auth"
APPS = "/apis/apps/v1/namespaces/auth"
SEEDED = 1798624800000  # 2026-12-30T10:00:00Z
SERVICE, CONFIGMAP = f"{NS}/services/keycloak", f"{NS}/configmaps/slot"


class Kube:
    """Objects by path; a scaled object becomes ready after `after[name]` looks (None: never)."""

    def __init__(self):
        self.objects = {SERVICE: {"spec": {"selector": {"app": "keycloak", switch.SLOT_KEY: "a"}}},
                        CONFIGMAP: {"data": {"active": "a"}}}
        for kind, name, n in (("deployments", "keycloak-a", 1), ("deployments", "keycloak-b", 0),
                              ("statefulsets", "postgres", 1), ("statefulsets", "postgres-b", 0)):
            self.objects[f"{APPS}/{kind}/{name}"] = {"spec": {"replicas": n},
                                                     "status": {"replicas": n, "readyReplicas": n}}
        self.after: dict[str, int | None] = {}
        self.looks: dict[str, int] = {}
        self.refuse, self.keep, self.scaled = set(), set(), []

    def send(self, method, path, body=None, **_):
        if method == "GET":
            obj = self.objects[path]
            name = path.rsplit("/", 1)[1]
            self.looks[name] = self.looks.get(name, 0) + 1
            wanted = obj.get("spec", {}).get("replicas")
            if wanted is not None and name in self.after:
                after = self.after[name]
                if wanted == 0 or (after is not None and self.looks[name] > after):
                    obj["status"] = {"replicas": wanted, "readyReplicas": wanted}
                else:
                    obj["status"] = {"replicas": wanted, "readyReplicas": 0}
            return 200, copy.deepcopy(obj)
        base = path.removesuffix("/scale")
        if base in self.refuse:
            return 403, "forbidden"
        if path.endswith("/scale"):
            self.scaled.append((base.rsplit("/", 2)[1], base.rsplit("/", 1)[1], body["spec"]["replicas"]))
            self.objects[base]["spec"]["replicas"] = body["spec"]["replicas"]
            self.after.setdefault(base.rsplit("/", 1)[1], 0)
            self.looks[base.rsplit("/", 1)[1]] = 0
            return 200, {}
        if base not in self.keep:
            for key, value in body.items():
                self.objects[base].setdefault(key, {}).update(value)
        return 200, copy.deepcopy(self.objects[base])


def realms(version_users: str = "") -> dict:
    out = {}
    for r in switch.REALMS:
        out[r] = {"settings": {"realm": r, "attributes": {"frontendUrl": "", switch.FLAG: "2026-12-30T10:00:00Z"}},
                  "users": [{"id": f"{r}-1", "username": "liis@example.org", "email": "liis@example.org",
                             "createdTimestamp": SEEDED - 86_400_000, "attributes": {}, "realmRoles": ["member"],
                             "credentials": [{"id": f"{r}-c", "type": "webauthn",
                                              "credentialData": json.dumps({"counter": 4, "aaguid": "x"})}]}],
                  "clients": [{"clientId": "console", "sessions": 2, "offlineSessions": 1, "enabled": True}],
                  "groups": [{"name": "team", "roleMappings": {"realmMappings": [{"name": "member"}]}}]}
    return out


class Slot:
    def __init__(self, version: str):
        jwks = {r: {"keys": [{"kid": f"{r}-k1"}, {"kid": f"{r}-k2"}]} for r in switch.REALMS}
        self.held = {"version": version, "realms": realms(), "jwks": jwks}

    def record(self):
        return copy.deepcopy(self.held)


@pytest.fixture
def world() -> dict:
    return {"kube": Kube(), "said": [], "code": None, "waits": [], "slots": {}}


def run(world, fn, *args, **kwargs):
    world["said"] = []
    try:
        world["code"] = fn(*args, out=world["said"].append, **kwargs)
    except switch.Failed as e:
        world["said"].append(f"verdict: nothing done: {e}")
        world["code"] = 1


class Clock:
    def __init__(self, waits):
        self.now, self.waits = 0.0, waits

    def sleep(self, s):
        self.waits.append(s)
        self.now += s

    def __call__(self):
        return self.now


@given(parsers.parse("StatefulSet postgres-b becomes ready after {looks:d} looks"))
def ready_after(world, looks):
    world["kube"].after["postgres-b"] = looks


@given("Deployment keycloak-b never becomes ready")
def never(world):
    world["kube"].after["keycloak-b"] = None
    world["never"] = True


@given("Deployment keycloak-b runs 1 pod")
def runs_one(world):
    world["kube"].objects[f"{APPS}/deployments/keycloak-b"] = {"spec": {"replicas": 1},
                                                              "status": {"replicas": 1, "readyReplicas": 1}}


@given("the API server keeps Service keycloak's old selector")
def keeps(world):
    world["kube"].keep.add(SERVICE)


@given("the API server refuses to change ConfigMap slot")
def refuses(world):
    world["kube"].refuse.add(CONFIGMAP)


def _scale(world, what, at, replicas, wait=600.0):
    clock = Clock(world["waits"])
    kube = world["kube"]
    if world.get("never"):
        real = kube.send

        def send(method, path, body=None, **kw):
            answer = real(method, path, body, **kw)
            kube.after["keycloak-b"] = None
            return answer
        kube.send = send
    run(world, switch.scale, kube, what, at, replicas, wait, sleep=clock.sleep, clock=clock)


@when(parsers.parse("the switch scales {what} of slot {at} to {replicas:d}, waiting {wait:d} seconds"))
def scale_wait(world, what, at, replicas, wait):
    _scale(world, what, at, replicas, float(wait))


@when(parsers.parse("the switch scales {what} of slot {at} to {replicas:d}"))
def scale(world, what, at, replicas):
    _scale(world, what, at, replicas)


@when(parsers.parse("the switch serves slot {at}"))
def serve(world, at):
    run(world, switch.serve, world["kube"], at)


@when(parsers.parse("the switch archives slot {at}"))
def archive(world, at):
    run(world, switch.archive, world["kube"], at)


@given(parsers.parse('both slots hold the same realms on Keycloak "{version}"'))
def same(world, version):
    world["slots"] = {"a": Slot(version), "b": Slot(version)}


@given("the serving slot has 3 more sessions and a passkey counter moved on")
def signed_in(world):
    held = world["slots"]["a"].held["realms"]["family"]
    held["clients"][0]["sessions"] += 3
    held["users"][0]["credentials"][0]["credentialData"] = json.dumps({"counter": 9, "aaguid": "x"})


@given("the candidate's realm team lacks the freeze flag")
def no_flag(world):
    world["slots"]["b"].held["realms"]["team"]["settings"]["attributes"].pop(switch.FLAG)


@given("the candidate lacks a user of realm family")
def lacks_user(world):
    world["slots"]["b"].held["realms"]["family"]["users"] = []


@given("the serving slot's JWKS of realm team is not a key set")
def not_jwks(world):
    world["slots"]["a"].held["jwks"]["team"] = {"error": "unknown_error"}


@given("both slots' JWKS of realm team hold no key")
def no_keys(world):
    for at in ("a", "b"):
        world["slots"][at].held["jwks"]["team"] = {"keys": []}


@given("the candidate's JWKS of realm sustenaut lacks a key id")
def lacks_kid(world):
    world["slots"]["b"].held["jwks"]["sustenaut"]["keys"].pop()


@given("a person signed in to the serving slot for the first time after the seed")
def first_sign_in(world):
    world["slots"]["a"].held["realms"]["family"]["users"][0]["attributes"][switch.SIGNED_IN] = [str(SEEDED + 5)]


@given("a wallet sign-in made an account on the serving slot after the seed")
def new_account(world):
    world["slots"]["a"].held["realms"]["family"]["users"].append(
        {"id": "new", "username": "mari@example.org", "createdTimestamp": SEEDED + 60_000})


@given("the candidate's realm family carries config-cli's import checksum anew")
def checksum(world):
    attributes = world["slots"]["a"].held["realms"]["family"]["settings"]["attributes"]
    attributes["de.adorsys.keycloak.config.import-checksum-default"] = "old"
    world["slots"]["b"].held["realms"]["family"]["settings"]["attributes"].pop(switch.FLAG)


@given(parsers.parse("the candidate's {what} differs"))
def differs(world, what):
    family = world["slots"]["b"].held["realms"]["family"]
    if what == "user's role":
        family["users"][0]["realmRoles"] = []
    elif what == "client":
        family["clients"][0]["enabled"] = False
    else:
        family["groups"][0]["roleMappings"]["realmMappings"] = []


@when(parsers.parse('the switch judges candidate {cand} against serving {serving}, version "{version}", '
                    'seeded at "{at}"'))
def judge_seeded(world, cand, serving, version, at):
    from datetime import datetime
    run(world, switch.judge, world["slots"][serving], world["slots"][cand], version,
        int(datetime.fromisoformat(at).timestamp() * 1000))


@when(parsers.parse('the switch judges candidate {cand} against serving {serving}, version "{version}"'))
def judge(world, cand, serving, version):
    run(world, switch.judge, world["slots"][serving], world["slots"][cand], version)


def said_in_order(world, lines):
    at = 0
    for line in lines:
        found = next((i for i, s in enumerate(world["said"]) if i >= at and s.startswith(line)), None)
        assert found is not None, (line, world["said"])
        at = found + 1


@then(parsers.re(r'it says (?P<lines>".*")'))
def it_says(world, lines):
    said_in_order(world, [part.strip('" ') for part in lines.replace('" and "', '", "').split('", "')])


@then(parsers.parse("it exits {code:d}"))
def exits(world, code):
    assert world["code"] == code, world["said"]


@then(parsers.parse("StatefulSet postgres-b was asked for {n:d} replica through its scale subresource"))
def asked(world, n):
    assert world["kube"].scaled == [("statefulsets", "postgres-b", n)]


@then("nothing was scaled")
def nothing_scaled(world):
    assert world["kube"].scaled == []


@then(parsers.parse("it waited {seconds:d} seconds {times:d} times"))
def waited(world, seconds, times):
    assert world["waits"] == [seconds] * times, world["waits"]


@then(parsers.parse("Service keycloak selects app keycloak, slot {at}"))
def selects(world, at):
    assert world["kube"].objects[SERVICE]["spec"]["selector"] == {"app": "keycloak", switch.SLOT_KEY: at}


@then(parsers.parse("ConfigMap slot names slot {at}"))
def names(world, at):
    assert world["kube"].objects[CONFIGMAP]["data"]["active"] == at


@then(parsers.parse('nothing it says holds "{text}"'))
def private(world, text):
    assert not any(text in line for line in world["said"]), world["said"]
