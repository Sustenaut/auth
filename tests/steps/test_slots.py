"""Steps for slots.feature: the two slots' manifests, read as k8s/ lists them."""

from __future__ import annotations

import copy
import json
import subprocess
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


def _env(container: dict) -> dict:
    return {e["name"]: e.get("value") for e in container["env"]}


@then("StatefulSets postgres and postgres-b, as slots a and b, archive through wal-push-active and read ConfigMap slot in both containers")
def archive_gated(objects):
    for name, slot in (("postgres", "a"), ("postgres-b", "b")):
        spec = objects[("StatefulSet", name)]["spec"]["template"]["spec"]
        postgres, walg = spec["containers"]
        assert "archive_mode=on" in postgres["args"]
        assert "archive_command=/usr/local/bin/wal-push-active %p" in postgres["args"]
        assert not any("wal-g wal-push" in a for a in postgres["args"])
        assert walg["command"] == ["/usr/local/bin/walg-loop"]
        for container in (postgres, walg):
            env = _env(container)
            assert env["PGBACKUP_SLOT"] == slot
            assert env["PGBACKUP_ACTIVE_FILE"] == "/etc/pgbackup-slot/active"
            mount = next(m for m in container["volumeMounts"] if m["name"] == "slot")
            assert mount["mountPath"] == "/etc/pgbackup-slot" and mount["readOnly"]
        volume = next(v for v in spec["volumes"] if v["name"] == "slot")
        # Mounted whole (no subPath), so kubelet updates it in place when a switch flips it.
        assert volume == {"name": "slot", "configMap": {"name": "slot"}}


@then("StatefulSet postgres-b is postgres but for its name, its labels, 0 replicas, its slot b and its WAL-G prefix keycloak-b")
def same_postgres(objects):
    a = copy.deepcopy(objects[("StatefulSet", "postgres")])
    b = objects[("StatefulSet", "postgres-b")]
    a["metadata"]["name"] = a["spec"]["serviceName"] = "postgres-b"
    a["spec"]["replicas"] = 0
    a["spec"]["selector"]["matchLabels"] = {"app": "postgres-b"}
    a["spec"]["template"]["metadata"]["labels"] = {"app": "postgres-b"}
    for container in a["spec"]["template"]["spec"]["containers"]:
        for e in container["env"]:
            if e["name"] == "PGBACKUP_SLOT":
                e["value"] = "b"
            if e["name"] == "WALG_GS_PREFIX":
                assert e["value"] == "gs://sustenaut-auth-wal/keycloak"
                e["value"] = "gs://sustenaut-auth-wal/keycloak-b"
    assert a == b


@then("k8s/slot.yaml names slot a, until auth.yml renders the declared slot")
def slot_configmap(objects):
    assert objects[("ConfigMap", "slot")]["data"] == {"active": "a"}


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
    return {(doc["kind"], doc["metadata"]["name"]): doc
            for name in names for doc in [yaml.safe_load((tmp_path / name).read_text())]}


@when(parsers.parse("slot {declared} is checked against a live Service keycloak selecting {live}"),
      target_fixture="outcome")
def checked(declared, live):
    try:
        return {"said": active_slot.check(declared, _answer(live))}
    except active_slot.Refused as e:
        return {"refused": str(e)}


@then(parsers.parse("Service keycloak selects only Keycloak pods of slot {slot}"))
def service_slot(outcome, slot):
    service = outcome[("Service", "keycloak")]
    assert service["spec"]["selector"] == {"app": "keycloak", SLOT: slot}


@then(parsers.parse("ConfigMap slot names slot {slot}"))
def rendered_slot(outcome, slot):
    assert outcome[("ConfigMap", "slot")]["data"] == {"active": slot}


@then(parsers.parse("slot {slot}'s Keycloak and PostgreSQL run 1 replica each, and the other slot's 0"))
def rendered_replicas(outcome, slot):
    standby = "b" if slot == "a" else "a"
    database = {"a": "postgres", "b": "postgres-b"}
    assert outcome[("Deployment", f"keycloak-{slot}")]["spec"] == {"replicas": 1}
    assert outcome[("StatefulSet", database[slot])]["spec"] == {"replicas": 1}
    assert outcome[("Deployment", f"keycloak-{standby}")]["spec"] == {"replicas": 0}
    assert outcome[("StatefulSet", database[standby])]["spec"] == {"replicas": 0}


@then("every rendered patch names an object the manifests in k8s/ hold")
def patches_land(outcome):
    held = read()
    assert outcome and all(key in held for key in outcome), set(outcome) - set(held)


@then(parsers.parse('the deploy goes on: "{said}"'))
def goes_on(outcome, said):
    assert said in outcome.get("said", ""), outcome


@then(parsers.re(r'it is refused, naming "?(?P<named>[^"]+)"?$'))
def refused(outcome, named):
    assert named in outcome.get("refused", ""), outcome


def _dump(objects) -> dict:
    cron = objects[("CronJob", "backup")]
    (dump,) = cron["spec"]["jobTemplate"]["spec"]["template"]["spec"]["initContainers"]
    return dump


@then("the nightly dump picks its PostgreSQL from ConfigMap slot when it runs")
def dump_by_configmap(objects):
    dump = _dump(objects)
    assert "PGHOST" not in {e["name"] for e in dump["env"]}
    (mount,) = [m for m in dump["volumeMounts"] if m["mountPath"] == "/etc/pgbackup-slot"]
    volumes = objects[("CronJob", "backup")]["spec"]["jobTemplate"]["spec"]["template"]["spec"]["volumes"]
    assert {"name": mount["name"], "configMap": {"name": "slot"}} in volumes and mount["readOnly"]


@when(parsers.parse("the nightly dump runs while ConfigMap slot names {active}"), target_fixture="dumped")
def dump_runs(tmp_path, active):
    script = _dump(read())["command"][2].replace("/etc/pgbackup-slot/active", str(tmp_path / "active"))
    (tmp_path / "active").write_text(active + "\n")
    bin_ = tmp_path / "bin"
    bin_.mkdir()
    (bin_ / "pg_dump").write_text(f'#!/bin/sh\necho "$PGHOST" > {tmp_path}/host\n')
    (bin_ / "pg_dump").chmod(0o755)
    ran = subprocess.run(["sh", "-c", script], env={"PATH": f"{bin_}:/usr/bin:/bin"}, capture_output=True, text=True)
    host = tmp_path / "host"
    return {"code": ran.returncode, "host": host.read_text().strip() if host.exists() else "(none)"}


@then(parsers.parse("it dumps PostgreSQL {database}"))
def dumps(dumped, database):
    assert dumped["host"] == database, dumped
    assert (dumped["code"] == 0) == (database != "(none)"), dumped


@when("k8s/admin/switch.yaml is read", target_fixture="switch_role")
def switch_role() -> dict:
    docs = {doc["kind"]: doc for doc in yaml.safe_load_all((K8S / "admin" / "switch.yaml").read_text())}
    assert docs["RoleBinding"]["roleRef"]["name"] == docs["Role"]["metadata"]["name"] == "switch"
    assert docs["RoleBinding"]["subjects"] == [{"kind": "ServiceAccount", "name": "switch", "namespace": "auth"}]
    return docs["Role"]


@then("its Role may get and patch Service keycloak, ConfigMap slot and the scale of Deployments keycloak-a and keycloak-b and StatefulSets postgres and postgres-b, only get those objects themselves, and nothing else")
def switch_rules(switch_role):
    allowed = set()
    for rule in switch_role["rules"]:
        # resourceNames on every rule: a rule without them would reach every object of its kind.
        assert rule["resourceNames"] and set(rule["verbs"]) <= {"get", "patch"}, rule
        allowed |= {(g, r, n, v) for g in rule["apiGroups"] for r in rule["resources"]
                    for n in rule["resourceNames"] for v in rule["verbs"]}
    both = ("get", "patch")
    assert allowed == {
        *{("", "services", "keycloak", v) for v in both},
        *{("", "configmaps", "slot", v) for v in both},
        *{("apps", "deployments/scale", n, v) for n in ("keycloak-a", "keycloak-b") for v in both},
        *{("apps", "statefulsets/scale", n, v) for n in ("postgres", "postgres-b") for v in both},
        # The objects themselves only read: a patch there could change an image or a container.
        *{("apps", r, n, "get") for r in ("deployments", "statefulsets")
          for n in ("keycloak-a", "keycloak-b", "postgres", "postgres-b")},
    }
