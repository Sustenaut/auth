"""scripts/access_export.py against snapshots built here, as export-access.sh takes them."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest
from pytest_bdd import given, parsers, scenarios, then, when

scenarios("access-export.feature")

ROOT = Path(__file__).resolve().parents[2]
SOURCE = "sustenaut.access.source"


def names(text: str) -> list[str]:
    return [n.strip() for n in text.split(",") if n.strip()]


@pytest.fixture
def realm():
    return {"realm": {}, "clients": [], "top": [], "groups": {}, "users": [], "made": 0}


def mapping(client: str, roles: list[str]) -> dict:
    return {"clientMappings": {client: {"mappings": [{"name": r} for r in roles]}} if roles else {}}


def user(realm: dict, address: str | None, sets: list[str], enabled: bool = True, controller: bool = False,
         direct: list[str] = ()) -> None:
    realm["made"] += 1
    uid = f"user-{realm['made']}"
    by_name = {g["group"]["name"]: gid for gid, g in realm["groups"].items()}
    found = {"id": uid, "username": address or "nobody", "enabled": enabled}
    if address:
        found["email"] = address
    realm["users"].append({"user": found, "mappings": mapping("example.eu", list(direct)),
                           "realm_composite": ["controller"] if controller else [],
                           "groups": [by_name[s] for s in sets]})


def group(realm: dict, name: str, holds: list[str], description: str = "", parent: str | None = None) -> None:
    gid = f"group-{len(realm['groups']) + 1}"
    found = {"id": gid, "name": name, "attributes": {"description": [description]} if description else {}}
    if parent:
        found["path"] = f"/{parent}/{name}"
    realm["groups"][gid] = {"group": found, "mappings": mapping("example.eu", holds), "members": [], "children": []}
    if parent is None:
        realm["top"].append(gid)


@given(parsers.parse('a realm whose client "{client}" has the permissions "{roles}"'))
def realm_client(realm, client, roles):
    realm["clients"].append({"domain": client, "client": {"clientId": client},
                             "roles": [{"name": r, "attributes": {}} for r in names(roles)]})


@given(parsers.re(r'the set "(?P<name>[^"]+)" holds "(?P<holds>[^"]*)"$'))
def set_holds(realm, name, holds):
    group(realm, name, names(holds))


@given(parsers.parse('the set "{name}" described "{description}" holds "{holds}"'))
def set_described(realm, name, description, holds):
    group(realm, name, names(holds), description)


@given(parsers.parse('the set "{name}" described with {count:d} characters holds "{holds}"'))
def set_long(realm, name, count, holds):
    group(realm, name, names(holds), "d" * count)


@given(parsers.re(r'the subgroup "(?P<parent>[^"/]+)/(?P<name>[^"]+)" holds "(?P<holds>[^"]*)"$'))
def subgroup(realm, parent, name, holds):
    group(realm, name, names(holds), parent=parent)


@given(parsers.parse('"{role}" was made by hand on the page'))
def by_hand(realm, role):
    next(r for c in realm["clients"] for r in c["roles"] if r["name"] == role)["attributes"][SOURCE] = ["page"]


@given(parsers.parse('"{address}" is in the sets "{sets}"'))
def in_sets(realm, address, sets):
    user(realm, address, names(sets))


@given(parsers.parse('"{address}" is in no set'))
def in_no_set(realm, address):
    user(realm, address, [])


@given(parsers.re(r'"(?P<address>[^"]+)" is a controller in the sets "(?P<sets>[^"]*)"$'))
def controller(realm, address, sets):
    user(realm, address, names(sets), controller=True)


@given(parsers.parse('"{address}" is switched off, in the sets "{sets}"'))
def switched_off(realm, address, sets):
    user(realm, address, names(sets), enabled=False)


@given(parsers.parse('"{address}" holds "{roles}" directly'))
def direct(realm, address, roles):
    user(realm, address, [], direct=names(roles))


@given("an account with no address")
def no_address(realm):
    user(realm, None, [])


@when("the export runs")
def export_runs(ctx, realm):
    snapshot = {k: v for k, v in realm.items() if k != "made"}
    ran = subprocess.run([sys.executable, "-I", str(ROOT / "scripts" / "access_export.py")],
                         input=json.dumps(snapshot), capture_output=True, text=True, check=False)
    assert ran.returncode == 0, ran.stderr
    ctx.exported = json.loads(ran.stdout)
    ctx.notes = ran.stderr.splitlines()


@when(parsers.parse('export-access.sh runs with "{flag}"'))
def script_runs(ctx, flag):
    from pubtest.steps.programs import run_command  # noqa: PLC0415
    run_command(ctx, f"{ROOT / 'export-access.sh'} {flag}", None)


@then("the block is:")
def block_is(ctx, docstring):
    assert ctx.exported == json.loads(docstring), json.dumps(ctx.exported, indent=2)


@then(parsers.parse('the block\'s people are "{people}"'))
def people_are(ctx, people):
    assert list(ctx.exported["access"]["people"]) == names(people), ctx.exported


@then(parsers.parse('the block\'s sets are "{sets}"'))
def sets_are(ctx, sets):
    assert list(ctx.exported["access"]["sets"]) == names(sets), ctx.exported


@then(parsers.parse('it notes "{line}"'))
def notes(ctx, line):
    assert line in ctx.notes, "\n".join(ctx.notes)
