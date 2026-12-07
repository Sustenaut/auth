"""Steps for features/permission-sets.feature, against the local compose stack (README "Run it").

Run after the stack is up (auth-proofs runs it after dev/prove_team.py):

  python3 -m venv .stack-venv && tests/install-lock .stack-venv/bin/pip tests/stack/requirements.lock
  cd tests && ../.stack-venv/bin/python -m pytest -q stack

The controller signs in to the access page once, with an emailed code, and keeps that session for
every scenario; each scenario resets the rest of the team realm through the admin API. The page is
driven as a person would: its links, buttons, pickers and forms in a headless Chrome. A new set is
posted as its form would post it, so the server's refusals are seen for what the page's own picker
leaves out (the controller as first person). "Keycloak starts again" runs AUTH_RESTART_KEYCLOAK
(default: docker compose restart keycloak).
"""

from __future__ import annotations

import os
import re
import subprocess
import sys
import time
import urllib.parse
from pathlib import Path

import httpx
import pytest
from playwright.sync_api import sync_playwright
from pytest_bdd import given, parsers, scenarios, then, when

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "dev"))
sys.path.insert(0, str(ROOT))
import prove_family as pf  # noqa: E402
import prove_team as pt  # noqa: E402

scenarios("permission-sets.feature")

DOMAIN = pt.DOMAIN
ACCESS = pt.ACCESS
SECRET = "permission-sets-" + pf.ENV["KC_ADMIN_PASSWORD"][:16]
SOURCE = "sustenaut.access.source"
RESTART = os.environ.get("AUTH_RESTART_KEYCLOAK", "docker compose restart keycloak")


def email(name: str) -> str:
    return pt.CONTROLLER if name == "controller" else f"{name}.team@example.org"


def name_of(address: str) -> str:
    return address.split("@")[0].removesuffix(".team")


def names(text: str) -> list[str]:
    return [n.strip() for n in text.split(",") if n.strip()]


# ---- fixtures -----------------------------------------------------------------------------


@pytest.fixture(scope="module")
def api():
    with httpx.Client(base_url=f"{pf.KC}/admin/realms/team", auth=pf._AdminToken(), timeout=30) as client:
        yield client


@pytest.fixture(scope="module")
def browser():
    with sync_playwright() as pw:
        chrome = pw.chromium.launch(channel=os.environ.get("PW_CHANNEL", "chrome"),
                                    args=["--host-resolver-rules=MAP opportunity.sustenaut.eu ~NOTFOUND"])
        yield chrome
        chrome.close()


@pytest.fixture(scope="module")
def controller(api, browser):
    """The controller's account (made if missing) and their browser, signed in to the page."""
    me = pt.user(api, pt.CONTROLLER)
    if not me:
        api.post("/users", json={"username": pt.CONTROLLER, "email": pt.CONTROLLER, "emailVerified": True,
                                 "enabled": True}).raise_for_status()
        me = pt.user(api, pt.CONTROLLER)
    elif not me.get("enabled"):
        api.put(f"/users/{me['id']}", json={**me, "enabled": True}).raise_for_status()
    role = api.get("/roles/controller").json()
    api.post(f"/users/{me['id']}/role-mappings/realm", json=[role]).raise_for_status()
    context, page = pt.page_as(browser, pt.CONTROLLER)
    yield context, page
    context.close()


@pytest.fixture
def world():
    """What a scenario keeps between its steps."""
    return {}


# ---- the admin API ------------------------------------------------------------------------


def client_id(api) -> str:
    return pf.client_rep(api, DOMAIN)["id"]


def user_id(api, name: str) -> str:
    return pt.user(api, email(name))["id"]


def top_groups(api) -> list[dict]:
    return api.get("/groups", params={"max": 1000, "briefRepresentation": "false"}).json()


def group(api, name: str) -> dict:
    return next((g for g in top_groups(api) if g["name"] == name), {})


def make_set(api, name: str, roles: list[str], people: list[str], description: str = "") -> str:
    found = group(api, name)
    if not found:
        api.post("/groups", json={"name": name, "attributes": {"description": [description]}}).raise_for_status()
        found = group(api, name)
    cid = client_id(api)
    reps = [api.get(f"/clients/{cid}/roles/{r}").json() for r in roles]
    if reps:
        api.post(f"/groups/{found['id']}/role-mappings/clients/{cid}", json=reps).raise_for_status()
    for person in people:
        api.put(f"/users/{user_id(api, person)}/groups/{found['id']}").raise_for_status()
    return found["id"]


def set_roles(api, name: str) -> list[str]:
    found = group(api, name)
    assert found, f"there is no set {name}"
    mappings = api.get(f"/groups/{found['id']}/role-mappings/clients/{client_id(api)}").json()
    return sorted(r["name"] for r in mappings)


def set_people(api, name: str) -> list[str]:
    found = group(api, name)
    return sorted(name_of(u["email"]) for u in api.get(f"/groups/{found['id']}/members", params={"max": 1000}).json())


def effective(api, name: str) -> list[str]:
    rows = api.get(f"/users/{user_id(api, name)}/role-mappings/clients/{client_id(api)}/composite").json()
    return sorted(r["name"] for r in rows)


def direct(api, name: str) -> list[str]:
    rows = api.get(f"/users/{user_id(api, name)}/role-mappings/clients/{client_id(api)}").json()
    return sorted(r["name"] for r in rows)


def groups_of(api, name: str) -> list[str]:
    return sorted(g["name"] for g in api.get(f"/users/{user_id(api, name)}/groups").json())


def snapshot(api) -> dict:
    """The realm as the sets and the permissions stand: each set's roles, members and attributes,
    each person's direct grants, each permission's description and source."""
    cid = client_id(api)
    sets = {}
    for g in top_groups(api):
        sets[g["name"]] = (set_roles(api, g["name"]), set_people(api, g["name"]),
                           sorted((g.get("attributes") or {}).items()), len(g.get("subGroups") or []))
    people = {u["email"]: direct(api, name_of(u["email"])) for u in api.get("/users", params={"max": 1000}).json()}
    roles = {r["name"]: (r.get("description"), (r.get("attributes") or {}).get(SOURCE))
             for r in api.get(f"/clients/{cid}/roles", params={"briefRepresentation": "false"}).json()}
    return {"sets": sets, "people": people, "roles": roles}


# ---- the page -----------------------------------------------------------------------------


def open_tab(controller, path: str):
    _, page = controller
    page.goto(f"{pf.KC}/realms/team{path}")
    page.wait_for_load_state()
    return page


def said(page) -> str:
    page.wait_for_selector("#access-done")
    return page.inner_text("#access-done")


def click(page, selector: str) -> None:
    page.click(selector)
    page.wait_for_load_state()


def post(controller, path: str, form: dict, tab: str) -> None:
    """A form posted as the page posts it, with the session's token; then the page it leads to."""
    context, page = controller
    page.goto(f"{ACCESS}/{tab}")
    token = page.get_attribute("input[name=csrf]", "value")
    answer = context.request.post(f"{ACCESS}/{path}", form={"csrf": token, "tab": tab, **form}, max_redirects=0)
    assert answer.status == 303, f"{path}: {answer.status} {answer.text()[:200]}"
    page.goto(answer.headers["location"])
    page.wait_for_load_state()


def row(name: str) -> str:
    return f'tr[data-email="{email(name)}"]'


# ---- given --------------------------------------------------------------------------------


@given(parsers.parse('the team realm starts clean, with the permissions "{permissions}"'))
def clean(api, controller, permissions):
    me = pt.user(api, pt.CONTROLLER)
    for old in api.get("/users", params={"max": 1000}).json():
        if old["id"] != me["id"]:
            api.delete(f"/users/{old['id']}").raise_for_status()
    for old in api.get("/groups", params={"max": 1000}).json():
        api.delete(f"/groups/{old['id']}").raise_for_status()
    for old in [c for c in api.get("/clients").json() if (c.get("attributes") or {}).get("sustenaut.app.state")]:
        api.delete(f"/clients/{old['id']}").raise_for_status()
    api.post("/clients", json={
        "clientId": DOMAIN, "name": DOMAIN, "enabled": True, "protocol": "openid-connect", "publicClient": False,
        "secret": SECRET, "standardFlowEnabled": True, "directAccessGrantsEnabled": False, "redirectUris": [pt.CALLBACK],
        "attributes": {"sustenaut.app.state": "active", "sustenaut.app.domain": DOMAIN,
                       "sustenaut.app.email": pt.REGISTRANT, "pkce.code.challenge.method": "S256",
                       # No DNS record stands behind this client: the re-check must not come before the scenario ends.
                       "sustenaut.app.nextCheck": str(int(time.time()) + 86400), "sustenaut.app.misses": "0"},
        "protocolMappers": [{"name": "access", "protocol": "openid-connect", "protocolMapper": "sustenaut-access",
                             "config": {"id.token.claim": "true", "access.token.claim": "true",
                                        "userinfo.token.claim": "true", "introspection.token.claim": "true"}}],
    }).raise_for_status()
    pt.CLIENT["client_secret"] = SECRET
    cid = client_id(api)
    for role in names(permissions):
        api.post(f"/clients/{cid}/roles", json={"name": role}).raise_for_status()
        rep = api.get(f"/clients/{cid}/roles/{role}").json()
        if role != "doc-reviewers":  # the move gives it its source
            rep["attributes"] = {SOURCE: ["registration"]}
            api.put(f"/clients/{cid}/roles/{role}", json=rep).raise_for_status()
    for person, active in (("anna", True), ("bob", True), ("carl", False)):
        attributes = {"sustenaut.signedInAt": [str(int(time.time()))]} if active else {}
        api.post("/users", json={"username": email(person), "email": email(person), "emailVerified": True,
                                 "enabled": True, "firstName": person.title(), "attributes": attributes}).raise_for_status()


@given(parsers.parse('the set "{name}" holds "{roles}" with "{people}"'))
def a_set(api, name, roles, people):
    make_set(api, name, names(roles), names(people), description=f"The {name} set")


@given(parsers.parse('an empty set "{name}"'))
def empty_set(api, name):
    api.post("/groups", json={"name": name, "attributes": {"description": [f"The {name} set"]}}).raise_for_status()


@given(parsers.parse('the set "{name}" holds "{roles}" with "{people}", marked waiting'))
def a_waiting_set(api, name, roles, people):
    gid = make_set(api, name, names(roles), names(people), description=f"The {name} set")
    rep = api.get(f"/groups/{gid}").json()
    rep["attributes"]["sustenaut.access.waiting"] = ["true"]
    api.put(f"/groups/{gid}", json=rep).raise_for_status()


@given(parsers.parse('"{person}" is in the set "{name}"'))
def in_set(api, person, name):
    api.put(f"/users/{user_id(api, person)}/groups/{group(api, name)['id']}").raise_for_status()


@given(parsers.parse('"{person}" holds "{roles}" directly'))
def holds_directly(api, person, roles):
    cid = client_id(api)
    reps = [api.get(f"/clients/{cid}/roles/{r}").json() for r in names(roles)]
    api.post(f"/users/{user_id(api, person)}/role-mappings/clients/{cid}", json=reps).raise_for_status()


@given(parsers.parse('the set "{parent}" has a subgroup "{child}" holding "{roles}" with "{people}"'))
def a_subgroup(api, parent, child, roles, people):
    top = group(api, parent)
    api.post(f"/groups/{top['id']}/children", json={"name": child}).raise_for_status()
    sub = next(g for g in api.get(f"/groups/{top['id']}/children").json() if g["name"] == child)
    cid = client_id(api)
    reps = [api.get(f"/clients/{cid}/roles/{r}").json() for r in names(roles)]
    api.post(f"/groups/{sub['id']}/role-mappings/clients/{cid}", json=reps).raise_for_status()
    for person in names(people):
        api.put(f"/users/{user_id(api, person)}/groups/{sub['id']}").raise_for_status()


@given(parsers.parse("there are {count:d} sets"))
def many_sets(api, count):
    have = len(top_groups(api))
    for i in range(count - have):
        api.post("/groups", json={"name": f"filler-{i}", "attributes": {"description": ["filler"]}}).raise_for_status()
    assert len(top_groups(api)) == count


@given(parsers.parse('sustenaut.eu declares "{role}" described "{description}" as a need'))
def need_declares(role, description):
    declare(role, description, "need")


@when(parsers.parse('sustenaut.eu declares "{role}" described "{description}"'))
def registration_declares(role, description):
    declare(role, description, "registration")


def declare(role: str, description: str, source: str) -> None:
    httpx.post(f"{pt.REALM}/app-registration/{DOMAIN}/roles", auth=(DOMAIN, SECRET),
               json={"roles": [{"name": role, "description": description}], "source": source}).raise_for_status()


@given(parsers.parse('"{person}" and the controller have signed in to sustenaut.eu'))
def signed_in(api, browser, controller, world, person):
    context = browser.new_context()
    site = pt.Opportunity(context)
    page = context.new_page()
    site.start(page)
    pt.code_in(page, email(person))
    tokens = site.tokens(page)
    assert tokens, f"{person} could not sign in to {DOMAIN}"
    c_context, _ = controller
    c_site = pt.Opportunity(c_context)
    c_page = c_context.new_page()
    c_site.start(c_page)
    c_tokens = c_site.tokens(c_page)
    c_page.close()
    assert c_tokens, "the controller could not sign in to " + DOMAIN
    world["tokens"] = {person: tokens, "controller": c_tokens}
    world["contexts"] = [context]


def claims(world) -> dict:
    """Each signed-in person's access claim, from a refreshed ID token."""
    out = {}
    for person, tokens in world["tokens"].items():
        fresh = pt.refreshed(tokens)
        assert fresh.status_code == 200, f"{person}'s refresh failed: {fresh.text[:200]}"
        world["tokens"][person] = fresh.json()
        out[person] = sorted(pf.jwt_claims(fresh.json()["id_token"]).get("access", []))
    return out


def access_hash() -> str:
    answer = httpx.get(f"{pt.REALM}/app-registration/{DOMAIN}/access-state", auth=(DOMAIN, SECRET))
    answer.raise_for_status()
    return answer.json()["hash"]


@given("the access hash and claims are noted")
def noted(world):
    world["hash"], world["claims"] = access_hash(), claims(world)
    assert world["claims"]["anna"], "anna's claim is empty before the move"


# ---- when ---------------------------------------------------------------------------------


@when(parsers.parse('the controller opens "{path}"'))
def opens(controller, world, path):
    world["page"] = open_tab(controller, path)


@when(parsers.parse('"{person}" opens "{path}"'))
def someone_opens(browser, world, person, path):
    context, page = pt.page_as(browser, email(person))
    answer = page.goto(f"{pf.KC}/realms/team{path}")
    world["answer"] = (answer.status, page.content())
    context.close()


@when(parsers.parse('the controller posts to "{path}" for "{person}" with "{role}"'))
def posts_old(api, controller, world, path, person, role):
    context, page = controller
    page.goto(ACCESS)
    token = page.get_attribute("input[name=csrf]", "value")
    answer = context.request.post(f"{ACCESS}/{path}", form={"csrf": token, "user": user_id(api, person), "role": role},
                                  max_redirects=0)
    world["answer"] = (answer.status, answer.text())


@when(parsers.parse('the controller adds "{person}" to the set "{name}"'))
def adds_to_set(controller, world, person, name):
    page = open_tab(controller, "/access/users")
    page.select_option(f"{row(person)} select[name=set]", label=name)
    click(page, f'{row(person)} button[data-action="join"]')
    world["page"] = page


@when(parsers.parse('the controller takes "{person}" out of the set "{name}"'))
def takes_out(controller, world, person, name):
    page = open_tab(controller, "/access/users")
    click(page, f'{row(person)} span[data-set="{name}"] button[data-action="leave"]')
    world["page"] = page


@when(parsers.parse('the controller invites "{person}" with the sets "{sets}"'))
def invites(controller, world, person, sets):
    page = open_tab(controller, "/access/users")
    page.fill("#access-invite input[name=email]", email(person))
    page.fill("#access-invite input[name=first_name]", person.title())
    for name in names(sets):
        page.check(f'#access-invite input[data-name="{name}"]')
    click(page, "#access-invite button")
    world["page"] = page


@when(parsers.parse('the controller removes "{person}"'))
def removes(controller, world, person):
    page = open_tab(controller, "/access/users")
    click(page, f'{row(person)} button[data-action="remove"]')
    world["page"] = page


@when(parsers.parse('the controller takes the permission "{role}" out of the set "{name}"'))
def permission_out(controller, world, role, name):
    page = open_tab(controller, "/access/permissions")
    click(page, f'tr[data-permission="{DOMAIN}/{role}"] span[data-set="{name}"] button[data-action="permission-leave"]')
    world["page"] = page


@when(parsers.parse('the controller adds the permission "{role}" described "{description}" with its own set'))
def adds_permission_own(controller, world, role, description):
    world["page"] = add_permission(controller, role, description, own=True)


@when(parsers.parse('the controller adds the permission "{role}" described "{description}" with no set'))
def adds_permission_none(controller, world, role, description):
    world["page"] = add_permission(controller, role, description, own=False)


def add_permission(controller, role: str, description: str, own: bool):
    page = open_tab(controller, "/access/permissions")
    page.fill("#access-add-permission input[name=name]", role)
    page.fill("#access-add-permission input[name=description]", description)
    page.set_checked("#access-add-permission input[name=own]", own)
    click(page, "#access-add-permission button")
    return page


@when(parsers.parse('the controller describes the permission "{role}" as "{description}"'))
def describes(controller, world, role, description):
    page = open_tab(controller, "/access/permissions")
    the_row = f'tr[data-permission="{DOMAIN}/{role}"]'
    if page.locator(f"{the_row} input[name=description]").count() == 0:  # read-only: posted as its form would
        post(controller, "permission-describe", {"permission": f"{DOMAIN}/{role}", "description": description}, "permissions")
        world["page"] = controller[1]
        return
    page.fill(f"{the_row} input[name=description]", description)
    click(page, f'{the_row} button[data-action="describe"]')
    world["page"] = page


@when(parsers.re(r'the controller makes the set "(?P<name>[^"]*)" described "(?P<description>[^"]*)" '
                 r'with "(?P<permissions>[^"]*)" and first "(?P<first>[^"]*)"'))
def makes_set(api, controller, world, name, description, permissions, first):
    """Posted as the new-set form posts it: the page's picker never offers the controller."""
    context, page = controller
    page.goto(f"{ACCESS}/sets")
    token = page.get_attribute("#access-new-set input[name=csrf]", "value")
    body = [("csrf", token), ("tab", "sets"), ("name", name), ("description", description),
            ("user", user_id(api, first) if first else "")]
    body += [("permission", f"{DOMAIN}/{p}") for p in names(permissions)]
    answer = context.request.post(f"{ACCESS}/set-new", data=urllib.parse.urlencode(body), max_redirects=0,
                                  headers={"Content-Type": "application/x-www-form-urlencoded"})
    assert answer.status == 303, answer.status
    page.goto(answer.headers["location"])
    world["page"] = page


@when(parsers.parse('the controller renames the set "{name}" to "{new}" described "{description}"'))
def renames(controller, world, name, new, description):
    page = open_tab(controller, "/access/sets")
    card = f'article[data-set="{name}"]'
    page.click(f"{card} details summary")
    page.fill(f"{card} input[name=name]", new)
    page.fill(f"{card} input[name=description]", description)
    click(page, f'{card} button[data-action="set-edit"]')
    world["page"] = page


@when(parsers.parse('the controller deletes the set "{name}"'))
def deletes(controller, world, name):
    page = open_tab(controller, "/access/sets")
    card = f'article[data-set="{name}"]'
    page.click(f"{card} details summary")
    click(page, f'{card} button[data-action="set-delete"]')
    world["page"] = page


@when(parsers.parse('the controller moves the direct grant of "{role}" to "{person}" into its set'))
def adopts(controller, world, role, person):
    page = open_tab(controller, "/access/sets")
    click(page, f'#access-warnings li[data-kind="direct"][data-email="{email(person)}"][data-permission="{DOMAIN}/{role}"] button')
    world["page"] = page


@when(parsers.parse('the controller moves the subgroup "{path}"'))
def moves_subgroup(controller, world, path):
    page = open_tab(controller, "/access/users")
    click(page, f'#access-warnings li[data-kind="subgroup"][data-group="{path}"] button')
    world["page"] = page


@when("Keycloak starts again")
def restart(api, world):
    world["before restart"] = snapshot(api)
    subprocess.run(RESTART, shell=True, cwd=ROOT, check=True, capture_output=True)
    end = time.time() + 180
    while time.time() < end:
        try:
            if httpx.get(f"{pt.REALM}/.well-known/openid-configuration", timeout=5).status_code == 200:
                break
        except httpx.HTTPError:
            pass
        time.sleep(2)
    else:
        raise AssertionError("Keycloak did not come back within 3 minutes")


# ---- then ---------------------------------------------------------------------------------


@then("the page shows the users tab")
def users_tab(world):
    page = world["page"]
    assert page.get_attribute("#access-tab-users", "aria-current") == "page"
    assert page.locator("#access-users").count() == 1 and page.locator("#access-invite").count() == 1
    assert "password" not in page.content().lower() or page.locator("input[type=password]").count() == 0


@then(parsers.parse('the row of "{person}" shows the sets "{sets}"'))
def row_sets(world, person, sets):
    chips = world["page"].locator(f"{row(person)} span.access-chip[data-set]")
    assert sorted(chips.nth(i).get_attribute("data-set") for i in range(chips.count())) == sorted(names(sets))


@then(parsers.parse('the row of "{person}" shows the controller badge'))
def badge(world, person):
    assert world["page"].locator(f'{row(person)} [data-badge="controller"]').count() == 1


@then(parsers.parse('the permission "{role}" shows the sets "{sets}" and the source "{source}"'))
def permission_row(world, role, sets, source):
    the_row = world["page"].locator(f'tr[data-permission="{DOMAIN}/{role}"]')
    chips = the_row.locator("span.access-chip[data-set]")
    assert sorted(chips.nth(i).get_attribute("data-set") for i in range(chips.count())) == sorted(names(sets))
    assert the_row.locator(".access-source").inner_text().strip() == source


@then(parsers.parse('the card of "{name}" shows the permissions "{permissions}" and the people "{people}"'))
def card(world, name, permissions, people):
    the_card = world["page"].locator(f'article[data-set="{name}"]')
    perms = the_card.locator("span.access-chip[data-permission]")
    folks = the_card.locator("span.access-person")
    assert sorted(perms.nth(i).get_attribute("data-permission").split("/", 1)[1] for i in range(perms.count())) == sorted(names(permissions))
    assert sorted(name_of(folks.nth(i).get_attribute("data-email")) for i in range(folks.count())) == sorted(names(people))
    assert all(folks.nth(i).get_attribute("data-status") == "active" for i in range(folks.count()))


@then("the answer is 403 and shows nothing of the sets")
def refused_page(world):
    status, content = world["answer"]
    assert status == 403 and "access-refused" in content and "access-sets" not in content and "anna.team" not in content


@then("the answer is 404 or 405")
def no_route(world):
    assert world["answer"][0] in (404, 405), world["answer"]


@then(parsers.parse('the page says "{text}"'))
def page_says(world, text):
    message = said(world["page"])
    assert text in message, message


@then(parsers.parse('"{person}" has the permissions "{permissions}"'))
def has_permissions(api, person, permissions):
    assert effective(api, person) == sorted(names(permissions))


@then(parsers.parse('"{person}" has no permissions'))
def has_none(api, person):
    assert effective(api, person) == []


@then(parsers.parse('"{person}" holds nothing directly'))
def nothing_direct(api, person):
    assert direct(api, person) == []


@then(parsers.parse('"{person}" is in the set "{name}"'))
def is_in(api, person, name):
    assert name in groups_of(api, person), groups_of(api, person)


@then(parsers.parse('"{person}" is switched off and in no set'))
def switched_off(api, person):
    rep = pt.user(api, email(person))
    assert rep["enabled"] is False and groups_of(api, person) == [] and direct(api, person) == []


def warnings_on_every_tab(controller, selector: str, present: bool = True) -> None:
    for tab in ("users", "permissions", "sets"):
        page = open_tab(controller, f"/access/{tab}")
        found = page.locator(f"#access-warnings {selector}").count()
        assert (found > 0) == present, f"{tab}: {selector} found {found}"


@then(parsers.parse('every tab warns that the set "{name}" has nobody'))
def warns_nobody(controller, name):
    warnings_on_every_tab(controller, f'li.access-red[data-kind="nobody"][data-set="{name}"]')


@then(parsers.parse('every tab warns that the set "{name}" has only the controller'))
def warns_amber(controller, name):
    warnings_on_every_tab(controller, f'li.access-amber[data-kind="onlyController"][data-set="{name}"]')


@then(parsers.parse('no tab warns about the set "{name}"'))
def warns_not(controller, name):
    warnings_on_every_tab(controller, f'li[data-set="{name}"]', present=False)


@then(parsers.parse('every tab warns that "{person}" holds "{role}" directly'))
def warns_direct(controller, person, role):
    warnings_on_every_tab(controller, f'li[data-kind="direct"][data-email="{email(person)}"][data-permission="{DOMAIN}/{role}"]')


@then(parsers.parse('every tab warns that the permission "{role}" is in no set'))
def warns_orphan(controller, role):
    warnings_on_every_tab(controller, f'li.access-red[data-kind="orphan"][data-permission="{DOMAIN}/{role}"]')


@then(parsers.parse('every tab warns about the subgroup "{path}"'))
def warns_subgroup(controller, path):
    warnings_on_every_tab(controller, f'li[data-kind="subgroup"][data-group="{path}"]')


@then(parsers.parse('the set "{name}" holds "{roles}" with nobody'))
def holds_with_nobody(api, name, roles):
    assert set_roles(api, name) == sorted(names(roles)) and set_people(api, name) == []


@then(parsers.parse('the set "{name}" holds "{roles}" with "{people}"'))
def holds_with(api, name, roles, people):
    assert (set_roles(api, name), set_people(api, name)) == (sorted(names(roles)), sorted(names(people)))


@then(parsers.parse('the set "{name}" holds "{roles}"'))
def holds(api, name, roles):
    assert set_roles(api, name) == sorted(names(roles))


@then(parsers.parse('the set "{name}" is described "{description}"'))
def set_described(api, name, description):
    assert (group(api, name).get("attributes") or {}).get("description") == [description]


@then(parsers.parse('the permission "{role}" is described "{description}" from "{source}"'))
def permission_described(controller, role, description, source):
    page = open_tab(controller, "/access/permissions")
    the_row = page.locator(f'tr[data-permission="{DOMAIN}/{role}"]')
    field = the_row.locator("input[name=description]")
    shown = field.input_value() if field.count() else the_row.locator("td").first.inner_text()
    assert description in shown, shown
    assert the_row.locator(".access-source").inner_text().strip() == source


@then(parsers.parse('the set "{name}" is not waiting'))
def not_waiting(api, name):
    assert "sustenaut.access.waiting" not in (group(api, name).get("attributes") or {})


@then(parsers.parse('"{person}" holds "{roles}" directly'))
def holds_directly_then(api, person, roles):
    assert direct(api, person) == sorted(names(roles))


@then(parsers.parse('there is no permission "{role}"'))
def no_permission(api, role):
    assert role not in [r["name"] for r in api.get(f"/clients/{client_id(api)}/roles").json()]


@then(parsers.parse("there are {count:d} sets"))
def set_count(api, count):
    assert len(top_groups(api)) == count, [g["name"] for g in top_groups(api)]


@then("nobody holds anything directly")
def nobody_direct(api):
    held = {u["email"]: direct(api, name_of(u["email"])) for u in api.get("/users", params={"max": 1000}).json()}
    assert not any(held.values()), held


@then("the access hash and claims are as noted")
def as_noted(world):
    assert access_hash() == world["hash"], "the access hash changed"
    assert claims(world) == world["claims"]


@then(parsers.parse('the history of "{person}" says "{text}"'))
def history_says(controller, person, text):
    page = open_tab(controller, "/access/users")
    history = page.locator(f'details[data-history="{email(person)}"]').text_content()
    assert text in history, " ".join(history.split())[:400]


@then("the realm is as it was after the first start")
def unchanged(api, world):
    assert snapshot(api) == world["before restart"]


# ---- the preview --------------------------------------------------------------------------


@when("the preview runs")
def preview_runs(api, world):
    world["before preview"] = snapshot(api)
    ran = subprocess.run([str(ROOT / "export-access.sh"), "--preview"], cwd=ROOT, capture_output=True, text=True, check=False,
                         env={**pf.LOCAL_ENV, "KEYCLOAK_ADMIN_URL": pf.KC_ADMIN,
                              "AUTH_CONFIG_CLIENT_SECRET": pf.ENV["KC_ADMIN_PASSWORD"]})
    assert ran.returncode == 0, ran.stderr[-600:]
    world["preview"] = ran.stdout.splitlines()


@then("the preview changed nothing")
def preview_read_only(api, world):
    assert snapshot(api) == world["before preview"]


@then(parsers.parse('the preview prints "{text}"'))
def preview_prints(world, text):
    assert any(text in line for line in world["preview"]), "\n".join(world["preview"])


@then("the realm is as the preview said")
def as_previewed(api, world):
    """The realm before the preview, with each change the preview named, is the realm after the move."""
    before = world["before preview"]
    sets = {name: (set(v[0]), set(v[1])) for name, v in before["sets"].items()}
    direct_now = {e: set(v) for e, v in before["people"].items()}
    for line in world["preview"]:
        if m := re.fullmatch(r'make the set (\S+): ".*"', line):
            sets.setdefault(m[1], (set(), set()))
        elif m := re.fullmatch(r"the set (\S+) holds \S+/(\S+)", line):
            sets[m[1]][0].add(m[2])
        elif m := re.fullmatch(r"(\S+) joins the set (\S+)", line):
            sets[m[2]][1].add(name_of(m[1]))
        elif m := re.fullmatch(r"drop (\S+)'s direct grant of \S+/(\S+)", line):
            direct_now[m[1]].discard(m[2])
    after = snapshot(api)
    predicted = {name: (sorted(r), sorted(p)) for name, (r, p) in sets.items()}
    assert {name: (v[0], v[1]) for name, v in after["sets"].items()} == predicted
    assert {e: sorted(v) for e, v in direct_now.items()} == after["people"]
