"""The team realm's access as it stands, written as release-state's access block (version 1,
pubdeploy's access.py): the first org config, so that nobody's access changes on the day the
access converger takes over. From a snapshot taken through the admin API (export-access.sh),
changing nothing.

  python3 -I scripts/access_export.py < SNAPSHOT_JSON > access.json

The snapshot is the one the preview reads (permission_sets_preview.py): realm, clients
([{domain, client, roles}]), top (the top-level group ids), groups and users. On stdout:
{"access": {...}}, to go into state.json. On stderr: a line per thing the block does not
keep or that a person should look at, each starting "NOTE:" or "ODD:", and a count.

- Each set (a top-level group) is written whole: its description and every permission it
  holds. The block only adds to the sets the needs make, so this is safe as it stands, and a
  set made by hand, holding a permission no need declares yet (docs-reviewers holding
  storage-docs-review), is org config like any other.
- Each person with an account that is on, by their address in lower case, with their sets.
  A controller (the realm role, through a composite too) is listed in controllers and in
  no set: their memberships are dropped, as they hold every permission as controller.
- Not kept, and said: a switched-off account, an account with no address, a subgroup, a
  grant held directly rather than through a set.
"""

from __future__ import annotations

import json
import re
import sys

CONTROLLER = "controller"
SOURCE = "sustenaut.access.source"
DESCRIPTION = "description"
MAX_DESCRIPTION = 200
WORD = re.compile(r"[a-z0-9][a-z0-9-]*")


def export(snapshot: dict) -> tuple[dict, list[str]]:
    notes: list[str] = []
    domains = {c["client"]["clientId"]: c["domain"] for c in snapshot["clients"]}
    roles = {f"{c['domain']}/{r['name']}": r for c in snapshot["clients"] for r in c["roles"]}

    def held(mappings: dict) -> set[str]:
        out = set()
        for client_id, block in (mappings.get("clientMappings") or {}).items():
            if client_id in domains:
                out |= {f"{domains[client_id]}/{m['name']}" for m in block.get("mappings", [])}
        return out & set(roles)

    groups = snapshot["groups"]
    top = list(snapshot["top"])
    sets: dict[str, dict] = {}
    name_of: dict[str, str] = {}
    for gid in top:
        group = groups[gid]["group"]
        name = group["name"]
        name_of[gid] = name
        description = ((group.get("attributes") or {}).get(DESCRIPTION) or [""])[0].strip()
        permissions = sorted(held(groups[gid]["mappings"]))
        entry = {}
        if description:
            entry["description"] = description
        if permissions:
            entry["permissions"] = permissions
        if not WORD.fullmatch(name) or name == CONTROLLER:
            notes.append(f"ODD: the set {name} is not a lower-case name the block takes: rename it on the page, "
                         f"then export again")
        if len(description) > MAX_DESCRIPTION:
            notes.append(f"ODD: the set {name}'s description is longer than {MAX_DESCRIPTION} characters: "
                         f"shorten it on the page, then export again")
        if not entry:
            notes.append(f"NOTE: the set {name} holds no permission and has no description: left out")
            continue
        sets[name] = entry
    for gid, g in groups.items():
        if gid not in top:
            notes.append(f"ODD: {g['group'].get('path', g['group']['name']).lstrip('/')} is a subgroup: not kept; "
                         f"its people keep only the sets they are in themselves")

    in_a_set = {p for entry in sets.values() for p in entry.get("permissions", [])}
    for key, role in sorted(roles.items()):
        if ((role.get("attributes") or {}).get(SOURCE) or [""])[0] == "page":
            where = ", ".join(sorted(n for n, e in sets.items() if key in e.get("permissions", []))) or "no set"
            notes.append(f"NOTE: {key} was made by hand on the page; kept as org config in {where} "
                         f"until a need declares it")
        if key not in in_a_set:
            notes.append(f"NOTE: {key} is in no set")

    controllers: set[str] = set()
    people: dict[str, dict] = {}
    for u in sorted(snapshot["users"], key=lambda u: (u["user"].get("email") or "", u["user"]["id"])):
        user = u["user"]
        if user.get("serviceAccountClientLink"):
            continue
        address = (user.get("email") or "").strip().lower()
        if not address:
            notes.append(f"ODD: the account {user.get('username', user['id'])} has no address: not kept")
            continue
        if not user.get("enabled", True):
            notes.append(f"NOTE: {address} is switched off: not kept")
            continue
        mine = sorted(name_of[g] for g in u["groups"] if g in name_of and name_of[g] in sets)
        direct = sorted(held(u["mappings"]))
        if direct:
            notes.append(f"ODD: {address} holds {', '.join(direct)} directly, outside any set: the block keeps "
                         f"no direct grant")
        if CONTROLLER in u.get("realm_composite", []):
            controllers.add(address)
            if mine:
                notes.append(f"NOTE: {address} is a controller, so in no set: {', '.join(mine)} dropped")
            continue
        if address in people:
            notes.append(f"ODD: {address} has two accounts: their sets are joined")
            mine = sorted(set(mine) | set(people[address]["sets"]))
        people[address] = {"sets": mine}
    for address in controllers:
        people.pop(address, None)
    if not controllers:
        notes.append("ODD: nobody holds the role controller: access-check refuses a block without one")

    block = {"version": 1, "controllers": sorted(controllers),
             "sets": dict(sorted(sets.items())), "people": dict(sorted(people.items()))}
    odd = sum(1 for n in notes if n.startswith("ODD:"))
    notes.append(f"{len(controllers)} controller(s), {len(sets)} set(s), {len(people)} people; "
                 f"{len(notes)} note(s), {odd} odd")
    return {"access": block}, notes


def main() -> int:
    out, notes = export(json.load(sys.stdin))
    print(json.dumps(out, indent=2, ensure_ascii=False))
    print("\n".join(notes), file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
