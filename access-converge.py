"""The team realm's access as the access converger sees it, and the changes it applies:
pubdeploy's auth.access need runs this on the server over the admin channel, as
auth.sign-in-client runs register-app.py, on python3's standard input:

    python3 -I - --status [--realm team] [--client sustenaut.eu] < access-converge.py

prints one JSON object: the client's roles (name -> description), the top-level groups as
sets (description, the client's roles they hold, their members, and whether they hold
anything else), and each account by address (enabled, its removed stamp, controller, sets).
It changes nothing.

To apply, the caller puts the plan in front of the script on standard input, as one line
`PLAN = json.loads(<the plan's JSON text, as a Python string literal>)` (pubdeploy writes
`PLAN = __import__('json').loads(...)`; a string PLAN is read as JSON too), so nothing of it
is on the command line, where the server's process list would show it:

    {"realm": "team", "client": "sustenaut.eu",
     "operations": [{"op": "grant", "set": "data", "role": "data"}, ...]}

and it prints a line per operation done, and exits 1 at the first that fails (what was done
before it stays done; the next check sees it). Operations: create-role, role-description,
create-set, set-description, grant, revoke, join, leave, invite, delete-set, delete-role.
It refuses, whatever the plan says, to touch the realm role controller, to put an account
that is switched off or stamped removed in a set, or to invite one: those accounts are the
page's Remove person's, and off-limits to the converger.

The admin API: Keycloak's admin port (KEYCLOAK_ADMIN_URL, on the server 127.0.0.1:30180) and
the realm job's client (sustenaut-config), its secret in AUTH_CONFIG_CLIENT_SECRET. With
--reader, --status signs in at the realm itself as access-reader, a client that may only read
it (realm/team.json), its secret in AUTH_ACCESS_READER_SECRET: the convergence engine's check
reads the realm that way, in the cluster, and a plan given with --reader is refused. The script
reads no Secret itself: on the server, pubdeploy's need runs it under a shell that sets that
variable from the Secret auth-secrets there, so the value never leaves the server and is on no
command line. Locally, as admin-api.sh says.

Remove person, the access page's security action, is not a plan's operation: the converger
never removes anyone. `--remove EMAIL --by EMAIL` (the person removed, and who asked) switches
the account off and stamps it sustenaut.removedAt first, which keeps the converger off it from
then on, then signs it out everywhere and takes it out of every set, every client role and the
controller role. Switched off, it can't refresh any token, offline ones too. FamilyRemoval's
daily job deletes an account switched off and stamped 30 days earlier, passkeys too, unless it
is put back. Only an enabled controller may ask (--by), and never for themselves, so at least
one controller is always left; a registrant (the realm's, or a domain client's, unless they are
controller) is refused. An address with no account is nothing to remove, and an account
already off keeps its first stamp.

Put back and Resend invitation run alone too, asked by an enabled controller (--by), never for
themselves. `--restore EMAIL --by EMAIL` puts back an account Remove person switched off and
stamped: switched on again, the stamp gone, passkeys kept, and a new invitation. It refuses an
account that is not both switched off and stamped (not Remove person's to undo) and one already
deleted. It adds no set and no role: the account holds nothing until config names it again and
a Fulfil runs, so the converger's rule (never touch a stamped account) still holds. `--resend
EMAIL --by EMAIL` sends the invitation again, to an account switched on and not stamped. Both
send it as the converger's invite does, for --client. --status says `invited` for an account
with required actions still pending (it has not finished signing up).
"""

import argparse
import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

CONTROLLER = "controller"
REMOVED_AT = "sustenaut.removedAt"
REGISTRANT = "sustenaut.access.registrant"  # the realm's registrant (TeamAccess.REGISTRANT)
APP_REGISTRANT = "sustenaut.app.registrant"  # a domain client's registrant (AppRegistration.EMAIL)
DESCRIPTION = "description"
INVITE_LIFESPAN = 7 * 24 * 3600
OPERATIONS = ("create-role", "role-description", "create-set", "set-description", "grant", "revoke",
              "join", "leave", "invite", "delete-set", "delete-role")


class Refused(Exception):
    """An operation this script will not do, or one the admin API refused."""


READER = "access-reader"  # the team realm's view-only client, for --status --reader


def secret(name: str = "AUTH_CONFIG_CLIENT_SECRET") -> str:
    given = os.environ.get(name)
    if not given:
        raise Refused(f"no {name}: the admin client's secret is given in the environment")
    return given


# Each operation's fields, all required, all strings.
FIELDS = {"create-role": ("role", "description"), "role-description": ("role", "description"),
          "create-set": ("set", "description"), "set-description": ("set", "description"),
          "grant": ("set", "role"), "revoke": ("set", "role"), "join": ("set", "email"), "leave": ("set", "email"),
          "invite": ("email",), "delete-set": ("set",), "delete-role": ("role",)}


def sound(op: object) -> dict:
    if not isinstance(op, dict) or op.get("op") not in FIELDS:
        kind = op.get("op") if isinstance(op, dict) else op
        raise Refused(f"{kind!r} is not an operation; they are {', '.join(OPERATIONS)}")
    lacking = [f for f in FIELDS[op["op"]] if not isinstance(op.get(f), str) or not op[f]]
    if lacking:
        raise Refused(f"{op['op']} needs {', '.join(lacking)}")
    return op


class Admin:
    def __init__(self, base: str, realm: str, reader: bool = False):
        """Signed in as the realm job's client at master, or, as the reader, as the realm's own
        view-only client access-reader, which may read the realm and change nothing."""
        self.base, self.realm = base.rstrip("/"), realm
        client, at, given = ((READER, realm, secret("AUTH_ACCESS_READER_SECRET")) if reader
                             else ("sustenaut-config", "master", secret()))
        form = urllib.parse.urlencode({"grant_type": "client_credentials", "client_id": client,
                                       "client_secret": given}).encode()
        status, answer = self.send("POST", f"{self.base}/realms/{at}/protocol/openid-connect/token", form,
                                   "application/x-www-form-urlencoded", token=None)
        if status != 200 or "access_token" not in answer:
            raise Refused(f"the admin client could not sign in (HTTP {status})")
        self.token = answer["access_token"]

    @staticmethod
    def send(method: str, url: str, data: bytes | None, kind: str | None, token: str | None) -> tuple[int, object]:
        request = urllib.request.Request(url, data=data, method=method)
        request.add_header("Accept", "application/json")
        if kind:
            request.add_header("Content-Type", kind)
        if token:
            request.add_header("Authorization", f"Bearer {token}")
        try:
            with urllib.request.urlopen(request, timeout=20) as response:
                body = response.read()
                return response.status, json.loads(body) if body else {}
        except urllib.error.HTTPError as error:
            body = error.read()
            try:
                return error.code, json.loads(body) if body else {}
            except ValueError:
                return error.code, {}

    def call(self, method: str, path: str, body: object = None, ok: tuple[int, ...] = (200, 201, 204)) -> object:
        data = json.dumps(body).encode() if body is not None else None
        status, answer = self.send(method, f"{self.base}/admin/realms/{self.realm}{path}", data,
                                   "application/json" if data is not None else None, self.token)
        if status not in ok:
            raise Refused(f"{method} {path.split('?')[0]} answered HTTP {status}")
        return answer

    def get(self, path: str) -> object:
        return self.call("GET", path, ok=(200,))


def q(value: str) -> str:
    return urllib.parse.quote(value, safe="")


def client_of(admin: Admin, client_id: str) -> dict:
    found = [c for c in admin.get(f"/clients?clientId={q(client_id)}")
             if (c.get("attributes") or {}).get("sustenaut.app.state") in ("active", "declared", None)]
    if not found:
        raise Refused(f"the realm {admin.realm} has no client {client_id}")
    return found[0]


def address(user: dict) -> str:
    return (user.get("email") or user.get("username") or "").lower()


def account(admin: Admin, mail: str) -> dict | None:
    found = [u for u in admin.get(f"/users?email={q(mail)}&exact=true&briefRepresentation=false")
             if address(u) == mail]
    return found[0] if found else None


def status(admin: Admin, client_id: str) -> dict:
    client = client_of(admin, client_id)
    roles = {r["name"]: (r.get("description") or "")
             for r in admin.get(f"/clients/{client['id']}/roles?briefRepresentation=false")}
    users = {}
    for user in admin.get("/users?max=10000&briefRepresentation=false"):
        mail = address(user)
        if not mail:
            continue
        realm_roles = {r["name"] for r in admin.get(f"/users/{user['id']}/role-mappings/realm/composite")}
        stamp = ((user.get("attributes") or {}).get(REMOVED_AT) or [None])[0]
        users[mail] = {"enabled": bool(user.get("enabled")), "removed": stamp,
                       "controller": CONTROLLER in realm_roles, "sets": [],
                       "invited": bool(user.get("requiredActions"))}
    sets = {}
    for group in admin.get("/groups?max=1000&briefRepresentation=false"):
        mappings = admin.get(f"/groups/{group['id']}/role-mappings")
        held = [m["name"] for m in ((mappings.get("clientMappings") or {}).get(client_id) or {}).get("mappings", [])]
        other = bool(mappings.get("realmMappings")) or any(k != client_id for k in (mappings.get("clientMappings") or {})) \
            or bool(group.get("subGroupCount") or group.get("subGroups"))
        members = sorted(address(m) for m in admin.get(f"/groups/{group['id']}/members?max=10000&briefRepresentation=true")
                         if address(m))
        for mail in members:
            if mail in users:
                users[mail]["sets"].append(group["name"])
        sets[group["name"]] = {"description": ((group.get("attributes") or {}).get(DESCRIPTION) or [""])[0],
                               "permissions": sorted(held), "members": members, "other": other}
    return {"realm": admin.realm, "client": client_id, "roles": roles, "sets": sets, "people": users}


class Applier:
    def __init__(self, admin: Admin, client_id: str):
        self.admin, self.client = admin, client_of(admin, client_id)
        self.cid = self.client["id"]

    def group(self, name: str) -> dict:
        for g in self.admin.get(f"/groups?search={q(name)}&exact=true&max=100&briefRepresentation=false"):
            if g["name"] == name:
                return g
        raise Refused(f"there is no set {name}")

    def user(self, mail: str) -> dict | None:
        return account(self.admin, mail)

    def role(self, name: str) -> dict:
        if name == CONTROLLER:
            raise Refused("the controller is the access page's own: the converger never touches it")
        return self.admin.get(f"/clients/{self.cid}/roles/{q(name)}")

    def usable(self, mail: str) -> dict:
        user = self.user(mail)
        if user is None:
            raise Refused(f"{mail} has no account")
        if not user.get("enabled") or (user.get("attributes") or {}).get(REMOVED_AT):
            raise Refused(f"{mail} is switched off or removed: off-limits to the converger")
        return user

    def do(self, op: object) -> str:  # noqa: PLR0911 - one branch an operation
        op = sound(op)
        kind = op["op"]
        a = self.admin
        if kind == "create-role":
            if op["role"] == CONTROLLER:
                raise Refused("the converger never makes the controller")
            a.call("POST", f"/clients/{self.cid}/roles", {"name": op["role"], "description": op["description"]})
            return f"made the permission {op['role']}"
        if kind == "role-description":
            role = self.role(op["role"])
            a.call("PUT", f"/clients/{self.cid}/roles/{q(op['role'])}", {**role, "description": op["description"]})
            return f"described the permission {op['role']}"
        if kind == "create-set":
            a.call("POST", "/groups", {"name": op["set"], "attributes": {DESCRIPTION: [op["description"]]}})
            return f"made the set {op['set']}"
        if kind == "set-description":
            group = self.group(op["set"])
            attributes = {**(group.get("attributes") or {}), DESCRIPTION: [op["description"]]}
            a.call("PUT", f"/groups/{group['id']}", {**group, "attributes": attributes})
            return f"described the set {op['set']}"
        if kind in ("grant", "revoke"):
            group, role = self.group(op["set"]), self.role(op["role"])
            a.call("POST" if kind == "grant" else "DELETE", f"/groups/{group['id']}/role-mappings/clients/{self.cid}",
                   [role])
            return f"{'put' if kind == 'grant' else 'took'} {op['role']} {'in' if kind == 'grant' else 'from'} the set {op['set']}"
        if kind == "join":
            user, group = self.usable(op["email"]), self.group(op["set"])
            a.call("PUT", f"/users/{user['id']}/groups/{group['id']}")
            return f"put {op['email']} in the set {op['set']}"
        if kind == "leave":
            user, group = self.user(op["email"]), self.group(op["set"])
            if user is not None:
                a.call("DELETE", f"/users/{user['id']}/groups/{group['id']}")
            return f"took {op['email']} out of the set {op['set']}"
        if kind == "invite":
            mail = op["email"]
            if self.user(mail) is not None:
                raise Refused(f"{mail} has an account already: the converger invites new people only")
            a.call("POST", "/users", {"username": mail, "email": mail, "emailVerified": True, "enabled": True})
            user = self.user(mail)
            client_id = self.client["clientId"]
            a.call("PUT", f"/users/{user['id']}/execute-actions-email?client_id={q(client_id)}&lifespan={INVITE_LIFESPAN}",
                   ["webauthn-register-passwordless"])
            return f"made the account of {mail} and sent the invitation (the link works for 7 days)"
        if kind == "delete-set":
            a.call("DELETE", f"/groups/{self.group(op['set'])['id']}")
            return f"deleted the set {op['set']}"
        if kind == "delete-role":
            self.role(op["role"])
            a.call("DELETE", f"/clients/{self.cid}/roles/{q(op['role'])}")
            return f"deleted the permission {op['role']}"
        raise Refused(f"{kind!r} is not an operation; they are {', '.join(OPERATIONS)}")


def registrant(admin: Admin, mail: str) -> bool:
    """The realm's registrant, or a domain client's, as the access page counts them."""
    named = [((admin.get("").get("attributes") or {}).get(REGISTRANT) or "")]
    named += [((c.get("attributes") or {}).get(APP_REGISTRANT) or "") for c in admin.get("/clients?max=1000")]
    return any(n.lower() == mail for n in named if isinstance(n, str))


def controls(admin: Admin, mail: str) -> bool:
    """Whether the address is an enabled account holding the controller role."""
    user = account(admin, mail)
    if user is None or not user.get("enabled"):
        return False
    return any(r.get("name") == CONTROLLER for r in admin.get(f"/users/{user['id']}/role-mappings/realm"))


def remove(admin: Admin, mail: str, by: str) -> list[str]:
    """Remove person: switched off and stamped first, so a failure partway leaves the account
    closed; then signed out, then out of every set and role. Run again, it finishes the rest."""
    mail, by = mail.strip().lower(), by.strip().lower()
    if not mail or not by:
        raise Refused("--remove needs the address removed and --by who asked")
    if mail == by:
        raise Refused("nobody removes themselves")
    if not controls(admin, by):
        raise Refused(f"{by} is not an enabled controller: only a controller removes a person")
    user = account(admin, mail)
    if user is None:
        return [f"{mail} has no account: nothing to remove"]
    uid = user["id"]
    controller = [r for r in admin.get(f"/users/{uid}/role-mappings/realm") if r.get("name") == CONTROLLER]
    if not controller and registrant(admin, mail):
        raise Refused(f"{mail} is a registrant: the access page never removes one")
    done = []
    attributes = user.get("attributes") or {}
    if user.get("enabled") or not attributes.get(REMOVED_AT):
        stamp = attributes.get(REMOVED_AT) or [str(int(time.time()))]
        admin.call("PUT", f"/users/{uid}", {**user, "enabled": False, "attributes": {**attributes, REMOVED_AT: stamp}})
        done.append(f"switched {mail} off and stamped it removed (asked by {by})")
    admin.call("POST", f"/users/{uid}/logout")
    done.append(f"signed {mail} out everywhere")
    for group in admin.get(f"/users/{uid}/groups?max=1000"):
        admin.call("DELETE", f"/users/{uid}/groups/{group['id']}")
        done.append(f"took {mail} out of the set {group['name']}")
    mappings = admin.get(f"/users/{uid}/role-mappings")
    for client, held in (mappings.get("clientMappings") or {}).items():
        if held.get("mappings"):
            admin.call("DELETE", f"/users/{uid}/role-mappings/clients/{held['id']}", held["mappings"])
            done.append(f"took {mail}'s roles on {client}")
    if controller:
        admin.call("DELETE", f"/users/{uid}/role-mappings/realm", controller)
        done.append(f"took {mail}'s controller role")
    return done


def asker(admin: Admin, mail: str, by: str, flag: str) -> tuple[str, str]:
    """The address and who asked, both given, not the same, and the asker an enabled controller."""
    mail, by = mail.strip().lower(), by.strip().lower()
    if not mail or not by:
        raise Refused(f"{flag} needs the address and --by who asked")
    if mail == by:
        raise Refused(f"nobody {flag[2:]}s themselves")
    if not controls(admin, by):
        raise Refused(f"{by} is not an enabled controller: only a controller may {flag[2:]}")
    return mail, by


def invite(admin: Admin, user: dict, client_id: str) -> None:
    """The invitation, as the converger's invite operation sends it."""
    admin.call("PUT", f"/users/{user['id']}/execute-actions-email?client_id={q(client_id)}&lifespan={INVITE_LIFESPAN}",
               ["webauthn-register-passwordless"])


def restore(admin: Admin, mail: str, by: str, client_id: str) -> list[str]:
    """Put back: an account Remove person switched off and stamped, switched on again with the
    stamp gone (passkeys kept), and a new invitation. It is put in no set and given no role: it
    holds nothing until config names it again and a Fulfil runs."""
    mail, by = asker(admin, mail, by, "--restore")
    user = account(admin, mail)
    if user is None:
        raise Refused(f"{mail} has no account (deleted 30 days after removal): invite them as someone new")
    attributes = dict(user.get("attributes") or {})
    if user.get("enabled") or not attributes.get(REMOVED_AT):
        raise Refused(f"{mail} was not removed by Remove person (not both switched off and stamped): "
                      "nothing to put back")
    client = client_of(admin, client_id)["clientId"]
    attributes.pop(REMOVED_AT)
    admin.call("PUT", f"/users/{user['id']}", {**user, "enabled": True, "attributes": attributes})
    done = [f"switched {mail} on again and took the removed stamp away (asked by {by})"]
    invite(admin, user, client)
    done.append(f"sent {mail} a new invitation (the link works for 7 days); they are in no set until config says so")
    return done


def resend(admin: Admin, mail: str, by: str, client_id: str) -> list[str]:
    """Sends someone's invitation again (a new phone, say): only to an account switched on and
    not stamped removed."""
    mail, by = asker(admin, mail, by, "--resend")
    user = account(admin, mail)
    if user is None:
        raise Refused(f"{mail} has no account: the converger invites people config names")
    if not user.get("enabled") or (user.get("attributes") or {}).get(REMOVED_AT):
        raise Refused(f"{mail} is switched off or removed: put them back first")
    invite(admin, user, client_of(admin, client_id)["clientId"])
    return [f"sent {mail} the invitation again (asked by {by}; the link works for 7 days)"]


ALONE = {"remove": remove, "restore": restore, "resend": resend}


def main(argv: list[str], plan: "dict | str | None") -> int:
    parser = argparse.ArgumentParser(prog="access-converge.py")
    parser.add_argument("--status", action="store_true")
    parser.add_argument("--realm", default="team")
    parser.add_argument("--client", default="sustenaut.eu")
    parser.add_argument("--reader", action="store_true",
                        help="sign in as the realm's view-only client access-reader (AUTH_ACCESS_READER_SECRET); "
                             "only --status")
    parser.add_argument("--remove", metavar="EMAIL", help="Remove person: the address removed")
    parser.add_argument("--restore", metavar="EMAIL", help="Put back: the address removed earlier")
    parser.add_argument("--resend", metavar="EMAIL", help="Resend invitation: the address invited")
    parser.add_argument("--by", metavar="EMAIL", help="with --remove, --restore or --resend: who asked")
    args = parser.parse_args(argv)
    base = os.environ.get("KEYCLOAK_ADMIN_URL") or "http://127.0.0.1:30180"
    try:
        alone = [name for name in ALONE if getattr(args, name) is not None]
        if (plan is not None or alone) and args.reader:
            raise Refused("the reader reads only: a plan is applied as the realm job's client")
        if alone:
            if plan is not None or args.status or len(alone) > 1:
                raise Refused(f"--{alone[0]} runs alone: no plan, no --status, no other action")
            name = alone[0]
            admin = Admin(base, args.realm)
            extra = () if name == "remove" else (args.client,)
            for line in ALONE[name](admin, getattr(args, name), args.by or "", *extra):
                print(line, flush=True)
            return 0
        if plan is None:
            if not args.status:
                print("give --status, or a plan in front of the script", file=sys.stderr)
                return 2
            print(json.dumps(status(Admin(base, args.realm, args.reader), args.client), sort_keys=True))
            return 0
        if isinstance(plan, str):
            plan = json.loads(plan)
        if not isinstance(plan, dict):
            raise Refused("the plan must be a JSON object")
        applier = Applier(Admin(base, plan.get("realm", args.realm)), plan.get("client", args.client))
        for op in plan.get("operations", []):
            print(applier.do(op), flush=True)
        return 0
    except Refused as e:
        print(f"refused: {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:], globals().get("PLAN")))
