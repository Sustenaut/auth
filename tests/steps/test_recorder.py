"""tests/upgrade/recorder.py's compare, on records made here (no Keycloak: ci's suite)."""

from __future__ import annotations

import copy
import json
import re
import secrets
import subprocess
import sys
from pathlib import Path

import pytest
from pytest_bdd import given, parsers, scenarios, then, when

scenarios("recorder.feature")

UPGRADE = Path(__file__).resolve().parents[1] / "upgrade"
sys.path.insert(0, str(UPGRADE))

from compare import vanished_or_changed  # noqa: E402


# Made at each run, so no value in this file looks like a credential.
FIRST, SECOND = secrets.token_hex(8), secrets.token_hex(8)


def family() -> dict:
    return {
        "settings": {"realm": "family", "displayName": "auth.sustenaut.eu",
                     "attributes": {"sustenaut.access.registrant": "founder@example.org"}},
        "users": [{"id": "u-1", "username": "liis@example.org", "email": "liis@example.org", "enabled": True,
                   "credentials": [{"id": "c-1", "type": "webauthn-passwordless", "credentialData": "{}"}]}],
        "clients": [{"id": "k-1", "clientId": "example.net", "clientSecret": FIRST}],
    }


@pytest.fixture
def records() -> dict:
    return {}


@given(parsers.parse('a record of the realm "{name}"'))
def a_record(records, name):
    records["before"] = {"version": "26.8.0", "realms": {name: family()}}
    records["after"] = {"version": "26.8.2", "realms": copy.deepcopy(records["before"]["realms"])}


def realm_after(records) -> dict:
    return records["after"]["realms"]["family"]


@given(parsers.parse('the second record is the same with a new realm setting "{key}"'))
def new_setting(records, key):
    realm_after(records)["settings"][key] = True


@given(parsers.parse('in the second record the user "{uid}" has the email "{email}"'))
def new_email(records, uid, email):
    next(u for u in realm_after(records)["users"] if u["id"] == uid)["email"] = email


@given(parsers.parse('in the second record the client "{client_id}" is gone'))
def client_gone(records, client_id):
    realm_after(records)["clients"] = [c for c in realm_after(records)["clients"] if c["clientId"] != client_id]


@given(parsers.parse('in the second record the client "{client_id}" has a new secret'))
def new_secret(records, client_id):
    next(c for c in realm_after(records)["clients"] if c["clientId"] == client_id)["clientSecret"] = SECOND


@given(parsers.parse('in the second record the realm attribute "{key}" is "{value}"'))
def new_attribute(records, key, value):
    realm_after(records)["settings"]["attributes"][key] = value


@given(parsers.parse('in the second record the realm setting "{key}" is "{value}"'))
def new_setting_value(records, key, value):
    realm_after(records)["settings"][key] = value


@given("the second record is not JSON")
def not_json(records):
    records["after"] = "liis@example.org {"


@when("the records are compared")
def compared(records, tmp_path):
    paths = []
    for name in ("before", "after"):
        path = tmp_path / f"{name}.json"
        value = records[name]
        path.write_text(value if isinstance(value, str) else json.dumps(value))
        paths.append(str(path))
    records["run"] = subprocess.run([sys.executable, str(UPGRADE / "recorder.py"), "compare", *paths],
                                    capture_output=True, text=True, cwd=UPGRADE)


@when("the records are compared as the upgrade scenario compares them")
def compared_openly(records):
    records["lines"] = vanished_or_changed(records["before"]["realms"], records["after"]["realms"])


@then(parsers.parse('the comparison passes, saying "{text}"'))
def passes(records, text):
    run = records["run"]
    assert run.returncode == 0, run.stdout + run.stderr
    assert run.stdout.strip() == text


@then(parsers.parse('the comparison fails, naming "{line}"'))
def fails(records, line):
    run = records["run"]
    assert run.returncode == 1, run.stdout + run.stderr
    assert line in run.stdout.splitlines(), run.stdout


@then("nothing it printed holds an address")
def no_address(records):
    run = records["run"]
    assert not re.search(r"[\w.+-]+@[\w-]+\.", run.stdout + run.stderr), run.stdout + run.stderr


@then(parsers.parse('it names "{line}"'))
def names(records, line):
    assert line in records["lines"], records["lines"]


@then("the comparison can't run, exit 2")
def cannot_run(records):
    run = records["run"]
    assert run.returncode == 2, run.stdout + run.stderr
    assert "@" not in run.stdout + run.stderr
