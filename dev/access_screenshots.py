# /// script
# requires-python = ">=3.12"
# dependencies = ["httpx>=0.27", "playwright>=1.50", "pyyaml>=6"]
# ///
"""Screenshots of the access page's three tabs (users, permissions, sets) on the local compose
stack, with data like the live team realm's: sustenaut.eu's permissions with descriptions, a few
people (active, invited, removed), sets of one permission and of several, and the warnings the
page shows (a set with only the controller, a direct grant). For reviewing the page's look.

It replaces the team realm's people, sets and sustenaut.eu client, so run it on a stack kept for
this, not between proofs:

  uv run dev/access_screenshots.py OUT_DIR     # stack up: README "Run it"

Writes OUT_DIR/users.png, permissions.png and sets.png, 1440 px wide at device scale 2.
"""

import os
import sys
import time
from pathlib import Path

import httpx
from playwright.sync_api import sync_playwright

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import prove_family as pf  # noqa: E402
import prove_team as pt  # noqa: E402

DOMAIN = pt.DOMAIN
PERMISSIONS = {
    "convergence": "Use the convergence engine: runs, approvals, live run pages",
    "data": "Explore the team's datasets at data.sustenaut.eu",
    "docs-reviewers": "Sign off docs on the engine's approvals page",
    "estimate": "Read the estimate models at estimate.sustenaut.eu",
    "notebooks": "Read and run the notebooks at notebooks.sustenaut.eu",
    "observability": "See observability.sustenaut.eu: trends across the services' calls, signals and alerts",
    "opportunity": "Use the opportunity team site",
    "plan": "Read the business plan site at plan.sustenaut.eu",
    "pub": "Read the gated publication viewer at pub.sustenaut.eu",
    "release": "See release.sustenaut.eu, the repo and release overview",
    "review": "Review references at review.sustenaut.eu",
    "storage-corpus": "Read and write the shared corpus in storage",
    "storage-documents": "Read and write documents in storage",
}
PEOPLE = {  # address: (first, last, status)
    "ada.lovelace@example.org": ("Ada", "Lovelace", "active"),
    "grace.hopper@example.org": ("Grace", "Hopper", "active"),
    "alan.turing@example.org": ("Alan", "Turing", "active"),
    "katherine.johnson@example.org": ("Katherine", "Johnson", "invited"),
    "edsger.dijkstra@example.org": ("Edsger", "Dijkstra", "removed"),
}
SETS = {  # name: (description, permissions, people)
    "core-team": ("Everything the founding team uses day to day",
                  ["opportunity", "plan", "pub", "release", "review", "estimate", "notebooks"],
                  ["ada.lovelace@example.org", "grace.hopper@example.org"]),
    "data": (PERMISSIONS["data"], ["data"], ["ada.lovelace@example.org", "alan.turing@example.org"]),
    "docs-reviewers": (PERMISSIONS["docs-reviewers"], ["docs-reviewers"], ["grace.hopper@example.org"]),
    "storage": ("Read and write the corpus and documents in storage", ["storage-corpus", "storage-documents"],
                ["alan.turing@example.org", "katherine.johnson@example.org"]),
    "convergence": (PERMISSIONS["convergence"], ["convergence"], []),
    "observability": (PERMISSIONS["observability"], ["observability"], []),
}


def seed(api: httpx.Client) -> None:
    me = pt.user(api, pt.CONTROLLER)
    if not me:
        api.post("/users", json={"username": pt.CONTROLLER, "email": pt.CONTROLLER, "emailVerified": True,
                                 "enabled": True, "firstName": "Dana", "lastName": "Controller"}).raise_for_status()
        me = pt.user(api, pt.CONTROLLER)
    api.post(f"/users/{me['id']}/role-mappings/realm", json=[api.get("/roles/controller").json()]).raise_for_status()
    for old in api.get("/users", params={"max": 1000}).json():
        if old["id"] != me["id"]:
            api.delete(f"/users/{old['id']}").raise_for_status()
    for old in api.get("/groups", params={"max": 1000}).json():
        api.delete(f"/groups/{old['id']}").raise_for_status()
    for old in [c for c in api.get("/clients").json() if (c.get("attributes") or {}).get("sustenaut.app.state")]:
        api.delete(f"/clients/{old['id']}").raise_for_status()
    api.post("/clients", json={
        "clientId": DOMAIN, "name": DOMAIN, "enabled": True, "protocol": "openid-connect", "publicClient": False,
        "redirectUris": [pt.CALLBACK],
        "attributes": {"sustenaut.app.state": "active", "sustenaut.app.domain": DOMAIN, "sustenaut.app.email": pt.REGISTRANT,
                       "sustenaut.app.nextCheck": str(int(time.time()) + 86400), "sustenaut.app.misses": "0"},
    }).raise_for_status()
    cid = pf.client_rep(api, DOMAIN)["id"]
    for name, description in PERMISSIONS.items():
        source = "page" if name == "docs-reviewers" else "registration"
        api.post(f"/clients/{cid}/roles", json={"name": name, "description": description,
                                                "attributes": {"sustenaut.access.source": [source]}}).raise_for_status()
    ids = {}
    for email, (first, last, status) in PEOPLE.items():
        attributes = {"sustenaut.signedInAt": [str(int(time.time()))]} if status == "active" else {}
        if status == "removed":
            attributes["sustenaut.removedAt"] = [str(int(time.time()) - 3 * 86400)]
        api.post("/users", json={"username": email, "email": email, "emailVerified": True, "enabled": status != "removed",
                                 "firstName": first, "lastName": last, "attributes": attributes}).raise_for_status()
        ids[email] = pt.user(api, email)["id"]
    for name, (description, roles, people) in SETS.items():
        attributes = {"description": [description]}
        if not people:  # as the move leaves a set nobody held: amber until someone joins
            attributes["sustenaut.access.waiting"] = ["true"]
        api.post("/groups", json={"name": name, "attributes": attributes}).raise_for_status()
        gid = next(g["id"] for g in api.get("/groups", params={"max": 1000}).json() if g["name"] == name)
        reps = [api.get(f"/clients/{cid}/roles/{r}").json() for r in roles]
        api.post(f"/groups/{gid}/role-mappings/clients/{cid}", json=reps).raise_for_status()
        for email in people:
            api.put(f"/users/{ids[email]}/groups/{gid}").raise_for_status()
    # A permission held directly (the admin console), for its warning.
    api.post(f"/users/{ids['alan.turing@example.org']}/role-mappings/clients/{cid}",
             json=[api.get(f"/clients/{cid}/roles/plan").json()]).raise_for_status()


def main() -> int:
    out = Path(sys.argv[1] if len(sys.argv) > 1 else "screenshots")
    out.mkdir(parents=True, exist_ok=True)
    seed(pt.admin())
    with sync_playwright() as pw:
        browser = pw.chromium.launch(channel=os.environ.get("PW_CHANNEL", "chrome"))
        context, page = pt.page_as(browser, pt.CONTROLLER)
        shots = browser.new_context(viewport={"width": 1440, "height": 900}, device_scale_factor=2,
                                    storage_state=context.storage_state())
        tab = shots.new_page()
        for name in ("users", "permissions", "sets"):
            tab.goto(f"{pt.ACCESS}/{name}")
            tab.wait_for_load_state("networkidle")
            tab.screenshot(path=out / f"{name}.png", full_page=True)
            print(out / f"{name}.png")
        browser.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
