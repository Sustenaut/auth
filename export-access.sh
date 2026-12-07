#!/usr/bin/env bash
# The team realm's access as it stands, written as release-state's access block (version 1,
# pubdeploy's access.py): the controllers, each set with its description and permissions, and
# each person by address with their sets. It is the first org config, so nobody's access
# changes on the day the access converger takes over. Read-only: GETs through the admin API,
# nothing else. The block goes to stdout; to stderr, a line per thing it does not keep or that a
# person should look at ("NOTE:" or "ODD:"): switched-off accounts, direct grants, subgroups,
# permissions made by hand on the page (kept in their sets as org config), and a count. The
# export itself is scripts/access_export.py.
#
#   SUSTENAUT_SERVER=sustenaut ./with-secrets ./export-access.sh > access.json
#
# With --preview it prints instead what the one-time move to permission sets
# (PermissionSets.move, on Keycloak's first start) would do in a realm that has not had it,
# and any odd data it would meet, each such line starting "ODD:" (scripts/permission_sets_preview.py,
# which follows the Java step by step; the starter descriptions come from the file the move
# reads):
#
#   SUSTENAUT_SERVER=sustenaut ./with-secrets ./export-access.sh --preview
#
# It talks to the admin API as admin-api.sh says, so it reaches production only when asked to by
# name. Locally: KEYCLOAK_ADMIN_URL=http://localhost:8180 AUTH_CONFIG_CLIENT_SECRET=<KC_ADMIN_PASSWORD>.
set -euo pipefail

root="$(cd "$(dirname "$0")" && pwd)"
case "${1:-}" in
  "") plan=access_export.py ;;
  --preview) plan=permission_sets_preview.py ;;
  *) echo "usage: $0 [--preview]" >&2; exit 2 ;;
esac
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
  python3 -I "$root/scripts/$plan"
)
