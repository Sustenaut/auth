"""access-converge.py against a stand-in admin API: the Keycloak routes it uses, in memory."""

from __future__ import annotations

import json
import re
import subprocess
import sys
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest
from pytest_bdd import given, parsers, scenarios, then, when

scenarios("access-converge.feature")

SCRIPT = Path(__file__).resolve().parents[2] / "access-converge.py"
CID = "client-1"


def realm() -> dict:
    return {
        "roles": {"data": {"id": "r-data", "name": "data", "description": "Data"},
                  "docs-reviewers": {"id": "r-docs", "name": "docs-reviewers", "description": ""}},
        "groups": {"g-data": {"id": "g-data", "name": "data", "attributes": {"description": ["Data"]},
                              "roles": ["data"], "members": ["u-anna"]}},
        "users": {"u-anna": {"id": "u-anna", "username": "anna@example.org", "email": "anna@example.org",
                             "enabled": True, "realm": []},
                  "u-owner": {"id": "u-owner", "username": "owner@example.eu", "email": "owner@example.eu",
                              "enabled": True, "realm": ["controller"]},
                  "u-gone": {"id": "u-gone", "username": "gone@example.org", "email": "gone@example.org",
                             "enabled": False, "realm": []},
                  "u-boss": {"id": "u-boss", "username": "boss@example.eu", "email": "boss@example.eu",
                             "enabled": True, "realm": ["controller"]},
                  "u-founder": {"id": "u-founder", "username": "founder@example.org", "email": "founder@example.org",
                                "enabled": True, "realm": []},
                  "u-left": {"id": "u-left", "username": "left@example.org", "email": "left@example.org",
                             "enabled": False, "realm": [], "credentials": ["passkey"],
                             "attributes": {"sustenaut.removedAt": ["1765000000"], "note": ["kept"]}},
                  "u-waiting": {"id": "u-waiting", "username": "waiting@example.org", "email": "waiting@example.org",
                                "enabled": True, "realm": [], "requiredActions": ["webauthn-register-passwordless"]}},
        "attributes": {"sustenaut.access.registrant": "founder@example.org"},
        "clients": [{"id": CID, "clientId": "example.eu", "attributes": {"sustenaut.app.registrant": "owner@example.eu"}}],
        "client_roles": {"u-anna": ["data"]},
        "writes": [], "invitations": [], "logouts": [], "made": 0,
    }


class StandIn(BaseHTTPRequestHandler):
    state: dict = {}

    def log_message(self, *args):  # quiet
        pass

    def answer(self, status: int, body: object = None) -> None:
        data = json.dumps(body).encode() if body is not None else b""
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def body(self) -> object:
        size = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(size) if size else b""
        try:
            return json.loads(raw) if raw else None
        except ValueError:
            return urllib.parse.parse_qs(raw.decode())

    def route(self, method: str) -> None:  # noqa: C901, PLR0911, PLR0912 - one stand-in, every route
        s = self.state
        url = urllib.parse.urlparse(self.path)
        path, query = url.path, urllib.parse.parse_qs(url.query)
        body = self.body()
        if method == "POST" and (m := re.fullmatch(r"/realms/([^/]+)/protocol/openid-connect/token", path)):
            signed = (m[1], body["client_id"][0], body["client_secret"][0])
            s["signed_in"] = f"{signed[1]} at {signed[0]}"
            known = {("master", "sustenaut-config", "s"): "t", ("team", "access-reader", "r"): "v"}
            return self.answer(200, {"access_token": known[signed]}) if signed in known else self.answer(401, {})
        bearer = self.headers.get("Authorization")
        if bearer == "Bearer v" and method != "GET":  # the reader's token: Keycloak's 403 on a write
            s["writes"].append(f"{method} {path} (refused)")
            return self.answer(403, {})
        if bearer not in ("Bearer t", "Bearer v"):
            return self.answer(401, {})
        base = "/admin/realms/team"
        if not path.startswith(base):
            return self.answer(404, {})
        path = path[len(base):]
        if method != "GET":
            s["writes"].append(f"{method} {path}")
        user_rep = lambda u: {k: v for k, v in u.items() if k != "realm"}  # noqa: E731
        if method == "GET" and path == "":
            return self.answer(200, {"realm": "team", "attributes": s["attributes"]})
        if method == "GET" and path == "/clients":
            if "clientId" in query:
                return self.answer(200, [{"id": CID, "clientId": query["clientId"][0], "attributes": {}}])
            return self.answer(200, s["clients"])
        if m := re.fullmatch(r"/users/([^/]+)/groups", path):
            return self.answer(200, [{"id": g["id"], "name": g["name"]} for g in s["groups"].values()
                                     if m[1] in g["members"]])
        if m := re.fullmatch(r"/users/([^/]+)/role-mappings", path):
            held = s["client_roles"].get(m[1], [])
            return self.answer(200, {"clientMappings": {"example.eu": {"id": CID, "mappings": [{"name": r} for r in held]}}
                                     if held else {}})
        if m := re.fullmatch(rf"/users/([^/]+)/role-mappings/clients/{CID}", path):
            names = {r["name"] for r in body}
            s["client_roles"][m[1]] = [r for r in s["client_roles"].get(m[1], []) if r not in names]
            return self.answer(204)
        if m := re.fullmatch(r"/users/([^/]+)/role-mappings/realm", path):
            user = s["users"][m[1]]
            if method == "GET":
                return self.answer(200, [{"id": f"rr-{n}", "name": n} for n in user["realm"]])
            names = {r["name"] for r in body}
            user["realm"] = [r for r in user["realm"] if r not in names]
            return self.answer(204)
        if m := re.fullmatch(r"/users/([^/]+)/logout", path):
            s["logouts"].append(s["users"][m[1]]["email"])
            return self.answer(204)
        if method == "PUT" and (m := re.fullmatch(r"/users/([^/]+)", path)):
            s["users"][m[1]].update({k: v for k, v in body.items() if k != "realm"})
            return self.answer(204)
        if path == f"/clients/{CID}/roles":
            if method == "GET":
                return self.answer(200, list(s["roles"].values()))
            s["roles"][body["name"]] = {"id": f"r-{body['name']}", **body}
            return self.answer(201)
        if m := re.fullmatch(f"/clients/{CID}/roles/([^/]+)", path):
            name = urllib.parse.unquote(m[1])
            if name not in s["roles"]:
                return self.answer(404, {})
            if method == "GET":
                return self.answer(200, s["roles"][name])
            if method == "PUT":
                s["roles"][name].update(body)
                return self.answer(204)
            del s["roles"][name]
            return self.answer(204)
        if path == "/users":
            if method == "POST":
                s["made"] += 1
                uid = f"u-new-{s['made']}"
                s["users"][uid] = {"id": uid, **body, "realm": []}
                return self.answer(201)
            users = list(s["users"].values())
            if "email" in query:
                users = [u for u in users if u["email"] == query["email"][0]]
            return self.answer(200, [user_rep(u) for u in users])
        if m := re.fullmatch(r"/users/([^/]+)/role-mappings/realm/composite", path):
            return self.answer(200, [{"name": n} for n in s["users"][m[1]]["realm"]])
        if m := re.fullmatch(r"/users/([^/]+)/execute-actions-email", path):
            s["invitations"].append(s["users"][m[1]]["email"])
            return self.answer(204)
        if m := re.fullmatch(r"/users/([^/]+)/groups/([^/]+)", path):
            members = s["groups"][m[2]]["members"]
            if method == "PUT" and m[1] not in members:
                members.append(m[1])
            if method == "DELETE" and m[1] in members:
                members.remove(m[1])
            return self.answer(204)
        if path == "/groups":
            if method == "POST":
                gid = f"g-{body['name']}"
                s["groups"][gid] = {"id": gid, "name": body["name"], "attributes": body.get("attributes", {}),
                                    "roles": [], "members": []}
                return self.answer(201)
            groups = list(s["groups"].values())
            if "search" in query:
                groups = [g for g in groups if g["name"] == query["search"][0]]
            return self.answer(200, [{k: g[k] for k in ("id", "name", "attributes")} for g in groups])
        if m := re.fullmatch(r"/groups/([^/]+)/role-mappings", path):
            g = s["groups"][m[1]]
            return self.answer(200, {"clientMappings": {"example.eu": {"mappings": [{"name": r} for r in g["roles"]]}}
                                     if g["roles"] else {}})
        if m := re.fullmatch(rf"/groups/([^/]+)/role-mappings/clients/{CID}", path):
            g = s["groups"][m[1]]
            for role in body:
                if method == "POST" and role["name"] not in g["roles"]:
                    g["roles"].append(role["name"])
                if method == "DELETE" and role["name"] in g["roles"]:
                    g["roles"].remove(role["name"])
            return self.answer(204)
        if m := re.fullmatch(r"/groups/([^/]+)/members", path):
            return self.answer(200, [user_rep(s["users"][u]) for u in s["groups"][m[1]]["members"]])
        if m := re.fullmatch(r"/groups/([^/]+)", path):
            g = s["groups"][m[1]]
            if method == "PUT":
                g["attributes"] = body.get("attributes", {})
                return self.answer(204)
            if method == "DELETE":
                del s["groups"][m[1]]
                return self.answer(204)
            return self.answer(200, {k: g[k] for k in ("id", "name", "attributes")})
        return self.answer(404, {})

    def do_GET(self):  # noqa: N802
        self.route("GET")

    def do_POST(self):  # noqa: N802
        self.route("POST")

    def do_PUT(self):  # noqa: N802
        self.route("PUT")

    def do_DELETE(self):  # noqa: N802
        self.route("DELETE")


@pytest.fixture
def standin():
    state = realm()
    handler = type("Handler", (StandIn,), {"state": state})
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield {"state": state, "url": f"http://127.0.0.1:{server.server_address[1]}"}
    server.shutdown()


@pytest.fixture
def ran():
    return {}


@given("the stand-in realm")
def stand_in_realm(standin):
    return standin


def run(standin: dict, args: list[str], stdin: bytes, ran: dict) -> None:
    argv = [sys.executable, "-I", "-", *args]
    env = {"KEYCLOAK_ADMIN_URL": standin["url"], "AUTH_CONFIG_CLIENT_SECRET": "s", "AUTH_ACCESS_READER_SECRET": "r",
           "PATH": "/usr/bin:/bin"}
    done = subprocess.run(argv, input=stdin, capture_output=True, env=env, timeout=60, check=False)
    ran.update(argv=argv, code=done.returncode, out=done.stdout.decode(), err=done.stderr.decode())


@when(parsers.parse('access-converge.py runs with "{args}"'))
def runs_with(standin, ran, args):
    run(standin, args.split(), SCRIPT.read_bytes(), ran)


@when("access-converge.py applies the plan:")
def applies(standin, ran, docstring):
    plan = json.loads(docstring)
    ran["plan"] = docstring
    head = f"PLAN = __import__('json').loads({json.dumps(json.dumps(plan))})\n".encode()
    run(standin, [], head + SCRIPT.read_bytes(), ran)


@when(parsers.parse('access-converge.py runs with "{args}" and the plan:'))
def applies_with(standin, ran, args, docstring):
    head = f"PLAN = __import__('json').loads({json.dumps(docstring)})\n".encode()
    run(standin, args.split(), head + SCRIPT.read_bytes(), ran)


@then(parsers.parse('it signed in as "{who}"'))
def signed_in(standin, who):
    assert standin["state"].get("signed_in") == who, standin["state"].get("signed_in")


@then("it never signed in")
def never_signed_in(standin):
    assert "signed_in" not in standin["state"], standin["state"]["signed_in"]


@then("it succeeds")
def succeeds(ran):
    assert ran["code"] == 0, ran["err"]


@then("it fails")
def fails(ran):
    assert ran["code"] == 1, (ran["code"], ran["out"], ran["err"])


@then(parsers.parse('it prints "{text}"'))
def prints(ran, text):
    assert text in ran["out"], ran["out"]


@then(parsers.parse('it says "{text}"'))
def says(ran, text):
    assert text in ran["err"], ran["err"]


def status(ran) -> dict:
    return json.loads(ran["out"])


@then(parsers.parse('the status\'s roles are "{roles}"'))
def status_roles(ran, roles):
    assert sorted(status(ran)["roles"]) == [r.strip() for r in roles.split(",")]


@then(parsers.parse('the status\'s set "{name}" holds "{roles}" with the members "{members}"'))
def status_set(ran, name, roles, members):
    found = status(ran)["sets"][name]
    assert found["permissions"] == [r.strip() for r in roles.split(",")]
    assert found["members"] == [m.strip() for m in members.split(",")]
    assert found["other"] is False


@then(parsers.parse('the status says "{mail}" is controller'))
def status_controller(ran, mail):
    assert status(ran)["people"][mail]["controller"] is True


@then(parsers.parse('the status says "{mail}" is switched off'))
def status_off(ran, mail):
    assert status(ran)["people"][mail]["enabled"] is False


@then("the admin API was only read")
def only_read(standin):
    assert standin["state"]["writes"] == [], standin["state"]["writes"]


@then(parsers.parse('the stand-in\'s set "{name}" holds "{roles}" with the members "{members}"'))
def standin_set(standin, name, roles, members):
    s = standin["state"]
    g = s["groups"][f"g-{name}"]
    assert g["roles"] == [r.strip() for r in roles.split(",")]
    assert [s["users"][u]["email"] for u in g["members"]] == [m.strip() for m in members.split(",")]


@then(parsers.parse('the stand-in\'s set "{name}" has no members'))
def standin_empty(standin, name):
    assert standin["state"]["groups"][f"g-{name}"]["members"] == []


@then("its command line held no part of the plan")
def no_plan_on_argv(ran):
    line = " ".join(ran["argv"])
    assert "grant" not in line and "PLAN" not in line, line


@when(parsers.parse('access-converge.py removes "{mail}" as asked by "{by}"'))
def removes(standin, ran, mail, by):
    run(standin, ["--remove", mail, "--by", by], SCRIPT.read_bytes(), ran)


@then(parsers.parse('the stand-in\'s "{mail}" is in no set, holds no role and was signed out'))
def standin_removed(standin, mail):
    s = standin["state"]
    uid = next(k for k, u in s["users"].items() if u["email"] == mail)
    assert all(uid not in g["members"] for g in s["groups"].values())
    assert s["client_roles"].get(uid, []) == [] and s["users"][uid]["realm"] == []
    assert s["logouts"] == [mail], s["logouts"]


@then(parsers.parse('the stand-in\'s "{mail}" is switched off and stamped removed'))
def standin_stamped(standin, mail):
    user = next(u for u in standin["state"]["users"].values() if u["email"] == mail)
    assert user["enabled"] is False
    assert user["attributes"]["sustenaut.removedAt"][0].isdigit(), user["attributes"]


@then(parsers.parse('the stand-in sent one invitation, to "{mail}"'))
def invitation(standin, mail):
    assert standin["state"]["invitations"] == [mail]


@when(parsers.parse('access-converge.py puts back "{mail}" as asked by "{by}"'))
def puts_back(standin, ran, mail, by):
    run(standin, ["--restore", mail, "--by", by, "--client", "example.eu"], SCRIPT.read_bytes(), ran)


@when(parsers.parse('access-converge.py resends "{mail}"\'s invitation as asked by "{by}"'))
def resends(standin, ran, mail, by):
    run(standin, ["--resend", mail, "--by", by, "--client", "example.eu"], SCRIPT.read_bytes(), ran)


@then(parsers.parse('the stand-in\'s "{mail}" is switched on, not stamped, and in no set'))
def standin_back(standin, mail):
    s = standin["state"]
    uid, user = next((k, u) for k, u in s["users"].items() if u["email"] == mail)
    assert user["enabled"] is True
    assert "sustenaut.removedAt" not in user["attributes"], user["attributes"]
    assert user["attributes"]["note"] == ["kept"], user["attributes"]
    assert user["credentials"] == ["passkey"]
    assert all(uid not in g["members"] for g in s["groups"].values())
    assert s["client_roles"].get(uid, []) == [] and user["realm"] == []


@then(parsers.parse('the status says "{mail}" is invited'))
def status_invited(ran, mail):
    assert status(ran)["people"][mail]["invited"] is True


@then(parsers.parse('the status says "{mail}" is not invited'))
def status_not_invited(ran, mail):
    assert status(ran)["people"][mail]["invited"] is False
