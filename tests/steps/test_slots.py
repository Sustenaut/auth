"""Steps for slots.feature: the two slots' manifests, read as k8s/ lists them."""

from __future__ import annotations

import copy
import json
import sys
from pathlib import Path

import yaml
from pytest_bdd import parsers, scenarios, then, when

scenarios("slots.feature")

K8S = Path(__file__).resolve().parents[2] / "k8s"
SLOT = "sustenaut.eu/slot"


@when("the manifests in k8s/ are read", target_fixture="objects")
def read() -> dict:
    files = yaml.safe_load((K8S / "kustomization.yaml").read_text())["resources"]
    found = {}
    for name in files:
        for doc in yaml.safe_load_all((K8S / name).read_text()):
            if doc:
                found[(doc["kind"], doc["metadata"]["name"])] = doc
    return found


def _pod_labels(o: dict) -> dict:
    return o["spec"]["template"]["metadata"]["labels"]


def _matches(selector: dict, labels: dict) -> bool:
    return all(labels.get(k) == v for k, v in selector.items())


@then("Deployment keycloak-a selects only pods of slot a, and keycloak-b only pods of slot b")
def deployments(objects):
    a, b = objects[("Deployment", "keycloak-a")], objects[("Deployment", "keycloak-b")]
    assert ("Deployment", "keycloak") not in objects
    assert a["spec"]["selector"]["matchLabels"] == {"app": "keycloak", SLOT: "a"} == _pod_labels(a)
    assert b["spec"]["selector"]["matchLabels"] == {"app": "keycloak", SLOT: "b"} == _pod_labels(b)
    assert not _matches(a["spec"]["selector"]["matchLabels"], _pod_labels(b))
    assert not _matches(b["spec"]["selector"]["matchLabels"], _pod_labels(a))


@then("Services keycloak-a and keycloak-b each select one slot's Keycloak pods")
def slot_services(objects):
    for slot in "ab":
        assert objects[("Service", f"keycloak-{slot}")]["spec"]["selector"] == {"app": "keycloak", SLOT: slot}


@then("only Service keycloak, keycloak-a, keycloak-b and keycloak-admin select Keycloak pods")
def only_these(objects):
    pods = [_pod_labels(o) for (kind, _), o in objects.items() if kind in ("Deployment", "StatefulSet")]
    selecting = {name for (kind, name), o in objects.items() if kind == "Service"
                 and any(_matches(o["spec"].get("selector") or {"none": "none"}, p) for p in pods
                         if p.get("app") == "keycloak")}
    # keycloak-admin is closed by default (its selector matches no pod), so it selects none here.
    assert selecting <= {"keycloak", "keycloak-a", "keycloak-b", "keycloak-admin"}, selecting
    assert {"keycloak", "keycloak-a", "keycloak-b"} <= selecting


@then("no pod of postgres-b is selected by Service postgres")
def postgres_apart(objects):
    assert not _matches(objects[("Service", "postgres")]["spec"]["selector"],
                        _pod_labels(objects[("StatefulSet", "postgres-b")]))
    assert objects[("Service", "postgres-b")]["spec"]["selector"] == {"app": "postgres-b"}


@then("Deployment keycloak-b is keycloak-a but for its name, its slot label, 0 replicas and its database postgres-b")
def alike(objects):
    a = copy.deepcopy(objects[("Deployment", "keycloak-a")])
    b = objects[("Deployment", "keycloak-b")]
    a["metadata"]["name"], a["spec"]["replicas"] = "keycloak-b", 0
    a["spec"]["selector"]["matchLabels"][SLOT] = "b"
    _pod_labels(a)[SLOT] = "b"
    for e in a["spec"]["template"]["spec"]["containers"][0]["env"]:
        if e["name"] == "KC_DB_URL":
            e["value"] = "jdbc:postgresql://postgres-b:5432/keycloak"
    assert a == b


@then("StatefulSet postgres-b has 0 replicas and archive_mode off")
def standby(objects):
    pb = objects[("StatefulSet", "postgres-b")]
    assert pb["spec"]["replicas"] == 0
    assert pb["spec"]["template"]["spec"]["containers"][0]["args"] == ["postgres", "-c", "archive_mode=off"]


@then("StatefulSet postgres-b has one container, with no WAL-G setting and no Google credential")
def silent(objects):
    spec = objects[("StatefulSet", "postgres-b")]["spec"]["template"]["spec"]
    (container,) = spec["containers"]
    assert not any(e["name"].startswith(("WALG", "GOOGLE")) for e in container["env"])
    assert [m["name"] for m in container["volumeMounts"]] == ["data"] and "volumes" not in spec


@then("StatefulSet postgres-b's pod template is postgres's but for those, its labels and its name")
def same_postgres(objects):
    a = copy.deepcopy(objects[("StatefulSet", "postgres")])
    b = objects[("StatefulSet", "postgres-b")]
    keep = {"POSTGRES_DB", "POSTGRES_USER", "POSTGRES_PASSWORD", "PGDATA"}
    pg = a["spec"]["template"]["spec"]["containers"][0]
    pg["args"] = ["postgres", "-c", "archive_mode=off"]
    pg["env"] = [e for e in pg["env"] if e["name"] in keep]
    pg["volumeMounts"] = [m for m in pg["volumeMounts"] if m["name"] == "data"]
    a["spec"]["template"]["spec"]["containers"] = [pg]
    a["spec"]["template"]["spec"].pop("volumes")
    a["metadata"]["name"] = a["spec"]["serviceName"] = "postgres-b"
    a["spec"]["replicas"] = 0
    a["spec"]["selector"]["matchLabels"] = {"app": "postgres-b"}
    a["spec"]["template"]["metadata"]["labels"] = {"app": "postgres-b"}
    assert a == b


# --- The active slot (dev/active_slot.py) ---------------------------------------------------------

sys.path.insert(0, str(K8S.parent / "dev"))
import active_slot  # noqa: E402

LIVE = {
    "slot a": {"app": "keycloak", SLOT: "a"},
    "slot b": {"app": "keycloak", SLOT: "b"},
    "app keycloak only": {"app": "keycloak"},
}


def _answer(live: str) -> str:
    """kubectl-read's one-line answer to get service keycloak --ignore-not-found -o json."""
    if live == "no Service":
        reply = {"code": 0, "stdout": "", "stderr": ""}
    elif live == "an unreadable one":
        reply = {"code": 1, "stdout": "", "stderr": "connection refused"}
    else:
        service = {"kind": "Service", "metadata": {"name": "keycloak"}, "spec": {"selector": LIVE[live]}}
        reply = {"code": 0, "stdout": json.dumps(service), "stderr": ""}
    return json.dumps(reply) + "\n"


@when(parsers.parse("the manifests are rendered for slot {slot}"), target_fixture="outcome")
def rendered(slot, tmp_path):
    try:
        names = active_slot.render(slot, tmp_path)
    except active_slot.Refused as e:
        return {"refused": str(e)}
    return {doc["kind"]: doc for name in names for doc in [yaml.safe_load((tmp_path / name).read_text())]}


@when(parsers.parse("slot {declared} is checked against a live Service keycloak selecting {live}"),
      target_fixture="outcome")
def checked(declared, live):
    try:
        return {"said": active_slot.check(declared, _answer(live))}
    except active_slot.Refused as e:
        return {"refused": str(e)}


@then(parsers.parse("Service keycloak selects only Keycloak pods of slot {slot}"))
def service_slot(outcome, slot):
    service = outcome["Service"]
    assert service["metadata"]["name"] == "keycloak"
    assert service["spec"]["selector"] == {"app": "keycloak", SLOT: slot}


@then(parsers.parse("the nightly dump reads PostgreSQL {database}"))
def dump_reads(outcome, database):
    cron = outcome["CronJob"]
    assert cron["metadata"]["name"] == "backup"
    (dump,) = cron["spec"]["jobTemplate"]["spec"]["template"]["spec"]["initContainers"]
    assert dump["name"] == "dump" and dump["env"] == [{"name": "PGHOST", "value": database}]


@then(parsers.parse('the deploy goes on: "{said}"'))
def goes_on(outcome, said):
    assert said in outcome.get("said", ""), outcome


@then(parsers.re(r'it is refused, naming "?(?P<named>[^"]+)"?$'))
def refused(outcome, named):
    assert named in outcome.get("refused", ""), outcome


@then("the manifests' dump reads PostgreSQL through PGHOST, postgres by default")
def dump_default(objects):
    cron = objects[("CronJob", "backup")]
    (dump,) = cron["spec"]["jobTemplate"]["spec"]["template"]["spec"]["initContainers"]
    assert {"name": "PGHOST", "value": "postgres"} in dump["env"]
    assert "-h" not in " ".join(dump["command"])
