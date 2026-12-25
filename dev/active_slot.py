#!/usr/bin/env python3
"""The active slot of the two-slot deploy (step 3b, keycloak-upgrade/step-3-slots-spec.md).

Release-state owns which slot serves: its variables block sets the Actions variable
AUTH_ACTIVE_SLOT (a or b), and .github/workflows/auth.yml renders it here:

  active_slot.py render SLOT       writes the kustomize patches for SLOT in the current directory
                                   (auth.yml runs it in k8s/) and prints their names: Service
                                   keycloak serves SLOT's Keycloak, the nightly dump reads SLOT's
                                   PostgreSQL, ConfigMap slot names SLOT (only SLOT archives), and
                                   SLOT runs (1 replica each) while the other slot is at 0
  active_slot.py check SLOT        reads kubectl-read's answer to
                                   ["get", "service", "keycloak", "--ignore-not-found", "-o", "json"]
                                   on stdin and fails unless the live Service already serves SLOT

A deploy never switches slots as a side effect (step 3 review, R1): when the live Service keycloak
serves the other slot, the declared slot and the live one disagree, and the deploy applies nothing
until they agree again. Only step 4's switch moves the live Service. Two cases pass without a
slot on the live Service: no Service keycloak yet (a new server), and the selector from before
slots, {app: keycloak}, when the declared slot is a, which is the Keycloak it already serves
(slot b runs at 0 replicas). That second case is one-shot by nature: once the Service names
slot a, the form from before slots never passes again, so it is no path for a switch.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

SLOT_KEY = "sustenaut.eu/slot"
# Each slot's PostgreSQL Service: slot a's is today's postgres (k8s/postgres.yaml), slot b's is
# postgres-b (k8s/slot-b.yaml).
DATABASE = {"a": "postgres", "b": "postgres-b"}
BEFORE_SLOTS = {"app": "keycloak"}


class Refused(Exception):
    pass


def selector(slot: str) -> dict:
    return {"app": "keycloak", SLOT_KEY: slot}


def known(slot: str) -> str:
    if slot not in DATABASE:
        raise Refused(f"AUTH_ACTIVE_SLOT is {slot!r}, not a or b: release-state's variables block sets it")
    return slot


def other(slot: str) -> str:
    return "b" if known(slot) == "a" else "a"


def replicas(kind: str, name: str, count: int, slot: str) -> str:
    return f"""\
# Rendered by dev/active_slot.py: slot {slot} serves (AUTH_ACTIVE_SLOT), so {name} runs {count}.
apiVersion: apps/v1
kind: {kind}
metadata:
  name: {name}
spec:
  replicas: {count}
"""


def patches(slot: str) -> dict[str, str]:
    known(slot)
    standby = other(slot)
    service = f"""\
# Rendered by dev/active_slot.py: Service keycloak serves slot {slot} (AUTH_ACTIVE_SLOT).
apiVersion: v1
kind: Service
metadata:
  name: keycloak
spec:
  selector:
    app: keycloak
    {SLOT_KEY}: {slot}
"""
    backup = f"""\
# Rendered by dev/active_slot.py: the nightly dump reads slot {slot}'s PostgreSQL (AUTH_ACTIVE_SLOT).
apiVersion: batch/v1
kind: CronJob
metadata:
  name: backup
spec:
  jobTemplate:
    spec:
      template:
        spec:
          initContainers:
            - name: dump
              env:
                - name: PGHOST
                  value: {DATABASE[slot]}
"""
    archive = f"""\
# Rendered by dev/active_slot.py: only slot {slot}'s PostgreSQL archives (AUTH_ACTIVE_SLOT).
apiVersion: v1
kind: ConfigMap
metadata:
  name: slot
data:
  active: {slot}
"""
    return {
        "active-slot-service.yaml": service,
        "active-slot-backup.yaml": backup,
        "active-slot-archive.yaml": archive,
        # The standby runs nothing outside a switch, so a deploy ends a switch's fall-back window
        # (the design's "until the next deploy").
        "active-slot-keycloak.yaml": replicas("Deployment", f"keycloak-{slot}", 1, slot),
        "active-slot-postgres.yaml": replicas("StatefulSet", DATABASE[slot], 1, slot),
        "standby-slot-keycloak.yaml": replicas("Deployment", f"keycloak-{standby}", 0, slot),
        "standby-slot-postgres.yaml": replicas("StatefulSet", DATABASE[standby], 0, slot),
    }


def render(slot: str, directory: Path | None = None) -> list[str]:
    directory = directory or Path.cwd()
    names = []
    for name, text in patches(slot).items():
        (directory / name).write_text(text)
        names.append(name)
    return names


def check(slot: str, answer: str) -> str:
    """What the live Service keycloak says beside the declared slot, or Refused."""
    known(slot)
    lines = [line for line in answer.splitlines() if line.strip()]
    if len(lines) != 1:
        raise Refused(f"kubectl-read gave {len(lines)} answers, not 1: the live Service keycloak is unknown")
    try:
        reply = json.loads(lines[0])
        code, stdout = reply["code"], reply["stdout"]
    except (ValueError, KeyError, TypeError):
        raise Refused("kubectl-read's answer is not {code, stdout, stderr}: the live Service keycloak is unknown") from None
    if code != 0:
        raise Refused(f"reading the live Service keycloak failed ({code}): {str(reply.get('stderr', '')).strip()}")
    if not stdout.strip():
        return f"no Service keycloak yet: it starts on slot {slot}"
    try:
        live = json.loads(stdout)["spec"]["selector"]
    except (ValueError, KeyError, TypeError):
        raise Refused("the live Service keycloak has no readable selector") from None
    if live == selector(slot):
        return f"Service keycloak serves slot {slot}, as declared"
    if live == BEFORE_SLOTS and slot == "a":
        return "Service keycloak serves the Keycloak from before slots, which is slot a: it now names slot a"
    serving = live.get(SLOT_KEY, "no single slot") if isinstance(live, dict) else "no single slot"
    raise Refused(
        f"the live Service keycloak serves {serving} ({json.dumps(live, sort_keys=True)}), and release-state "
        f"declares slot {slot}: a deploy never switches slots. Finish or undo the switch (step 4), or set "
        f"AUTH_ACTIVE_SLOT back to the live slot, then deploy again."
    )


def main(argv: list[str]) -> int:
    try:
        if len(argv) == 2 and argv[0] == "render":
            for name in render(argv[1]):
                print(name)
            return 0
        if len(argv) == 2 and argv[0] == "check":
            print(check(argv[1], sys.stdin.read()))
            return 0
    except Refused as e:
        print(f"::error::{e}")
        return 1
    print("usage: active_slot.py render SLOT | check SLOT < kubectl-read's answer", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
