"""What the one-time move to permission sets (PermissionSets.move) would do, from a snapshot of
the team realm taken through the admin API (preview-permission-sets.sh), changing nothing.

It follows the move step by step, as the Java does it, and says so line by line; anything the
move or the page treat specially is a line starting "ODD:". tests/features/permission-sets.feature
checks, on the local stack, that the move then does what this printed.

  python3 -I scripts/permission_sets_preview.py SNAPSHOT_DIR STARTERS_JSON

The snapshot directory holds realm.json, clients.json ([{domain, client, roles}]) and, per
group, group-<id>.json ({group, mappings, members, children}) with top.json listing the top-level
ids, and per person, user-<id>.json ({user, mappings, realm_composite, groups}).
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

WAITING = "sustenaut.access.waiting"
SOURCE = "sustenaut.access.source"
MAX_SETS = 100


def load(directory: Path) -> dict:
    read = lambda name: json.loads((directory / name).read_text(encoding="utf-8"))  # noqa: E731
    groups = {p.name[len("group-"):-len(".json")]: json.loads(p.read_text(encoding="utf-8"))
              for p in directory.glob("group-*.json")}
    users = [json.loads(p.read_text(encoding="utf-8")) for p in sorted(directory.glob("user-*.json"))]
    return {"realm": read("realm.json"), "clients": read("clients.json"), "top": read("top.json"),
            "groups": groups, "users": users}


def plan(snapshot: dict, starters: dict) -> list[str]:
    out: list[str] = []
    clients = {c["client"]["clientId"]: c for c in snapshot["clients"]}
    # Permissions: "domain/role" of each domain's client, by domain then name (PermissionSets.permissions).
    permissions = [f"{c['domain']}/{r['name']}" for c in snapshot["clients"] for r in sorted(c["roles"], key=lambda r: r["name"])]
    role_of = {f"{c['domain']}/{r['name']}": r for c in snapshot["clients"] for r in c["roles"]}

    def held_by_mappings(mappings: dict) -> set[str]:
        held = set()
        for client_id, block in (mappings.get("clientMappings") or {}).items():
            if client_id in clients:
                held |= {f"{client_id}/{m['name']}" for m in block.get("mappings", [])}
        return held

    groups = snapshot["groups"]
    # Sets as the move sees them: top-level groups, by name, with the permissions they hold and their members.
    sets = {}
    for gid in snapshot["top"]:
        g = groups[gid]
        sets[g["group"]["name"]] = {"id": gid, "holds": held_by_mappings(g["mappings"]),
                                    "members": [m["id"] for m in g["members"]],
                                    "waiting": (g["group"].get("attributes") or {}).get(WAITING) == ["true"], "new": False}
    users = {u["user"]["id"]: u for u in snapshot["users"]}

    def is_controller(uid: str) -> bool:
        return uid in users and "controller" in users[uid]["realm_composite"]

    def email(uid: str) -> str:
        return users[uid]["user"].get("email") or uid if uid in users else uid

    # What is there already: groups, subgroups, roles a group holds that are not permissions.
    for gid in snapshot["top"]:
        g = groups[gid]
        name = g["group"]["name"]
        people = ", ".join(sorted(email(m["id"]) for m in g["members"])) or "nobody"
        out.append(f"ODD: the group {name} is there already, holding {', '.join(sorted(sets[name]['holds'])) or 'no permission'}; in it: {people}")
    for gid, g in groups.items():
        if gid not in snapshot["top"]:
            out.append(f"ODD: {g['group'].get('path', g['group']['name']).lstrip('/')} is a subgroup (a warning with a button on the page)")
        stray = [m["name"] for m in g["mappings"].get("realmMappings", [])]
        stray += [f"{c}/{m['name']}" for c, b in (g["mappings"].get("clientMappings") or {}).items()
                  if c not in clients for m in b.get("mappings", [])]
        for role in stray:
            out.append(f"ODD: the group {g['group']['name']} holds {role}, which is not a permission")

    # Step 1: each permission in no set gets the set of its name.
    made = filled = 0
    for key in permissions:
        role = role_of[key]
        name = role["name"]
        starter = starters.get(name) or {"description": "", "source": "registration"}
        if not (role.get("attributes") or {}).get(SOURCE):
            out.append(f"source of {key}: {starter['source']}")
        if any(key in s["holds"] for s in sets.values()):
            continue
        if not (role.get("description") or "").strip():
            if starter["description"]:
                out.append(f"describe {key}: \"{starter['description']}\"")
            else:
                out.append(f"ODD: {key} has no description, and none is known: its set is made with an empty one")
        named = sets.get(name)
        if named is not None and named["members"]:
            people = ", ".join(sorted(email(m) for m in named["members"]))
            out.append(f"ODD: {key} stays in no set: the set {name} has people ({people}), who would gain it")
            continue
        if named is None:
            named = sets[name] = {"id": None, "holds": set(), "members": [], "waiting": True, "new": True}
            out.append(f"make the set {name}: \"{starter['description']}\"")
            made += 1
        else:
            named["waiting"] = True
            out.append(f"ODD: the empty set {name} is there already: it takes {key} and waits (amber)")
        named["holds"].add(key)
        out.append(f"the set {name} holds {key}")
        filled += 1

    # Step 2: each direct grant moves into the set of its name, unless that set would give more.
    joined = dropped = kept = 0
    for uid, u in sorted(users.items(), key=lambda item: (item[1]["user"].get("email") or "", item[0])):
        direct = sorted(held_by_mappings(u["mappings"]))
        direct = [k for k in direct if k in role_of]
        if not direct:
            continue
        mine = set(direct)
        for gid in u["groups"]:  # through groups: each one, and the groups above it
            while gid:
                mine |= held_by_mappings(groups[gid]["mappings"]) if gid in groups else set()
                gid = groups[gid]["group"].get("parentId") if gid in groups else None
        who = email(uid)
        if not u["user"].get("enabled", True):
            out.append(f"ODD: {who} is switched off and holds {', '.join(direct)} directly")
        for key in direct:
            name = key.split("/", 1)[1]
            named = sets.get(name)
            if named is None or key not in named["holds"]:
                out.append(f"ODD: keep {who}'s direct grant of {key}: no set {name} holds it")
                kept += 1
                continue
            more = sorted(named["holds"] - mine)
            if more:
                out.append(f"ODD: keep {who}'s direct grant of {key}: the set {name} would also give {', '.join(more)}")
                kept += 1
                continue
            if uid not in named["members"]:
                named["members"].append(uid)
                out.append(f"{who} joins the set {name}")
                joined += 1
            out.append(f"drop {who}'s direct grant of {key}")
            dropped += 1

    # Step 3: a set marked waiting that has people stops waiting.
    for name, s in sorted(sets.items()):
        people = [m for m in s["members"] if users.get(m, {}).get("user", {}).get("enabled", True) and not is_controller(m)]
        if s["waiting"] and people:
            s["waiting"] = False
            if not s["new"]:
                out.append(f"the set {name} has people: no longer waiting")
        elif s["waiting"] and s["new"]:
            out.append(f"the set {name} waits for its first person (amber)")
    if len(sets) > MAX_SETS:
        out.append(f"ODD: {len(sets)} sets after the move, more than the {MAX_SETS} the page allows")
    odd = sum(1 for line in out if line.startswith("ODD:"))
    out.append(f"{made} sets made, {filled} permissions put in a set, {joined} memberships added, "
               f"{dropped} direct grants dropped, {kept} kept; {odd} odd")
    return out


def main(argv: list[str]) -> int:
    if len(argv) != 3:
        print(__doc__.strip().splitlines()[0], file=sys.stderr)
        return 2
    starters = {k: v for k, v in json.loads(Path(argv[2]).read_text(encoding="utf-8")).items() if not k.startswith("_")}
    print("\n".join(plan(load(Path(argv[1])), starters)))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
