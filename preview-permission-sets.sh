#!/usr/bin/env bash
# Before the release with permission sets reaches a realm: what its one-time move
# (PermissionSets.move, on Keycloak's first start) would do there, and any odd data it would
# meet. Read-only: GETs through the admin API, nothing else. It prints the sets it would make
# (with their starter descriptions), each person who would join one, each direct grant it would
# drop, and every line the move or the page treat specially, each starting "ODD:" (groups and
# subgroups already there, a permission whose set of its name already has people, a role with no
# description, a switched-off account holding a grant, more than 100 sets, ...). The plan itself
# is scripts/permission_sets_preview.py, which follows the Java step by step; the starter
# descriptions come from the same file the move reads.
#
#   SUSTENAUT_SERVER=sustenaut ./with-secrets ./preview-permission-sets.sh
#
# It talks to the admin API as admin-api.sh says, so it reaches production only when asked to by
# name. Locally: KEYCLOAK_ADMIN_URL=http://localhost:8180 AUTH_CONFIG_CLIENT_SECRET=<KC_ADMIN_PASSWORD>.
set -euo pipefail

root="$(cd "$(dirname "$0")" && pwd)"
realm_name=${ACCESS_REALM:-team}
# shellcheck source=admin-api.sh
. "$root/admin-api.sh"
realm="$admin/admin/realms/$realm_name"

# The snapshot's own clean-up runs in a subshell: admin-api.sh's EXIT trap (it closes the admin
# tunnel to the server) must stay this shell's.
(
snap=$(mktemp -d)
trap 'rm -rf "$snap"' EXIT
api "$realm" > "$snap/realm.json"

# Each domain's sign-in client (active, or a placeholder holding its roles) and its roles.
printf '[' > "$snap/clients.json"
first=1
for domain in $(jq -r '.attributes["sustenaut.appRegistration.domains"] // "" | gsub(","; " ")' "$snap/realm.json"); do
  client=$(api "$realm/clients?clientId=$(uri "$domain")" |
    jq -c '[.[] | select(.attributes["sustenaut.app.state"] == "active" or .attributes["sustenaut.app.state"] == "declared")][0] // empty')
  [[ -n "$client" ]] || continue
  roles=$(api "$realm/clients/$(jq -r .id <<<"$client")/roles?briefRepresentation=false")
  [[ $first = 1 ]] || printf ',' >> "$snap/clients.json"
  first=0
  jq -cn --arg d "$domain" --argjson c "$client" --argjson r "$roles" '{domain: $d, client: $c, roles: $r}' >> "$snap/clients.json"
done
printf ']' >> "$snap/clients.json"

# Every group, subgroups too: what it holds, who is in it, what is under it.
group() {
  local id=$1 children
  children=$(api "$realm/groups/$id/children?max=1000&briefRepresentation=true")
  jq -cn --argjson g "$(api "$realm/groups/$id")" --argjson m "$(api "$realm/groups/$id/role-mappings")" \
    --argjson p "$(api "$realm/groups/$id/members?max=1000&briefRepresentation=true")" --argjson c "$children" \
    '{group: $g, mappings: $m, members: $p, children: [$c[].id]}' > "$snap/group-$id.json"
  for child in $(jq -r '.[].id' <<<"$children"); do
    group "$child"
  done
}
top=$(api "$realm/groups?max=1000&briefRepresentation=true" | jq -c '[.[].id]')
printf '%s' "$top" > "$snap/top.json"
for id in $(jq -r '.[]' <<<"$top"); do
  group "$id"
done

# Every person: direct grants, effective realm roles (controller), groups.
for id in $(api "$realm/users?max=1000&briefRepresentation=true" | jq -r '.[].id'); do
  jq -cn --argjson u "$(api "$realm/users/$id")" --argjson m "$(api "$realm/users/$id/role-mappings")" \
    --argjson r "$(api "$realm/users/$id/role-mappings/realm/composite")" \
    --argjson g "$(api "$realm/users/$id/groups?max=1000&briefRepresentation=true")" \
    '{user: $u, mappings: $m, realm_composite: [$r[].name], groups: [$g[].id]}' > "$snap/user-$id.json"
done

# One JSON object on stdin: the plan reads no path it is given.
shopt -s nullglob
jq -n --slurpfile realm "$snap/realm.json" --slurpfile clients "$snap/clients.json" --slurpfile top "$snap/top.json" \
  --argjson groups "$(jq -s 'map({key: .group.id, value: .}) | from_entries' /dev/null "$snap"/group-*.json)" \
  --argjson users "$(jq -s '.' /dev/null "$snap"/user-*.json)" \
  '{realm: $realm[0], clients: $clients[0], top: $top[0], groups: $groups, users: $users}' |
  python3 -I "$root/scripts/permission_sets_preview.py"
)
