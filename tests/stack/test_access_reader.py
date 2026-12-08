"""Steps for features/access-reader.feature, against the local compose stack, as
test_permission_sets.py runs (its fixtures and Givens are this feature's too)."""

from __future__ import annotations

import json
import subprocess
import sys

import httpx
import pytest
from conftest import ROOT, email, group, names, pf, pt, user_id
from pytest_bdd import parsers, scenarios, then, when

scenarios("access-reader.feature")


def reader_secret() -> str:
    return pf.ENV["SUSTENAUT_TEST_CLIENT_SECRET"]


@pytest.fixture
def seen():
    return {}


@when("access-converge.py reads the realm as access-reader")
def reads(seen):
    env = {"KEYCLOAK_ADMIN_URL": pf.KC, "AUTH_ACCESS_READER_SECRET": reader_secret(), "PATH": "/usr/bin:/bin"}
    done = subprocess.run([sys.executable, "-I", "-", "--status", "--reader", "--client", pt.DOMAIN],
                          input=(ROOT / "access-converge.py").read_bytes(), capture_output=True, env=env,
                          timeout=60, check=False)
    assert done.returncode == 0, done.stderr.decode()
    seen["status"] = json.loads(done.stdout)


@then(parsers.parse('it read the set "{name}" holding "{roles}" with "{people}"'))
def read_set(seen, name, roles, people):
    found = seen["status"]["sets"][name]
    assert found["permissions"] == names(roles), found
    assert found["members"] == [email(p) for p in names(people)], found


@then(parsers.parse('it read the permissions "{roles}"'))
def read_permissions(seen, roles):
    assert sorted(seen["status"]["roles"]) == names(roles), seen["status"]["roles"]


def reader_token() -> str:
    answer = httpx.post(f"{pf.KC}/realms/team/protocol/openid-connect/token", timeout=30,
                        data={"grant_type": "client_credentials", "client_id": "access-reader",
                              "client_secret": reader_secret()})
    answer.raise_for_status()
    return answer.json()["access_token"]


@when(parsers.parse('access-reader tries to make the set "{name}"'))
def tries_make(api, seen, name):
    seen["answer"] = httpx.post(f"{pf.KC}/admin/realms/team/groups", json={"name": name}, timeout=30,
                                headers={"Authorization": f"Bearer {reader_token()}"})


@when(parsers.parse('access-reader tries to take "{person}" out of "{name}"'))
def tries_leave(api, seen, person, name):
    path = f"/users/{user_id(api, person)}/groups/{group(api, name)['id']}"
    seen["answer"] = httpx.delete(f"{pf.KC}/admin/realms/team{path}", timeout=30,
                                  headers={"Authorization": f"Bearer {reader_token()}"})


@then("Keycloak refuses it with 403")
def refused(seen):
    assert seen["answer"].status_code == 403, (seen["answer"].status_code, seen["answer"].text)
