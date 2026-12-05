package eu.sustenaut.auth;

import static eu.sustenaut.auth.AppRegistration.*;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Consumer;
import java.util.stream.Collectors;
import java.util.stream.Stream;
import org.keycloak.models.ClientModel;
import org.keycloak.models.GroupModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.RoleModel;
import org.keycloak.models.UserModel;

/**
 * Permission sets in a realm with team access (TeamAccess): people get permissions only by
 * joining sets. Everything lives in Keycloak's own model, nothing beside it:
 *
 * <ul>
 *   <li>A <b>permission</b> is a client role on a domain's sign-in client (TeamAccess.clientOf);
 *       its description is the role's description, and the role's attribute {@value #SOURCE}
 *       says where it came from: {@code need} (a deploy need), {@code registration}
 *       (register-app.py --role, POST {domain}/roles) or {@code page} (added by hand).
 *   <li>A <b>set</b> is a top-level group holding client roles of any domain; its description is
 *       the group's attribute {@value #DESCRIPTION}. Being in a set is group membership.
 *   <li>The realm role {@value TeamAccess#CONTROLLER} is never in a set, and a controller never
 *       counts as a set's person: it already holds every permission.
 * </ul>
 *
 * <p>Keycloak's hasRole counts roles held through a group, so the access claim
 * (AccessClaimMapper) and the access hash (TeamAccess.stateHash) need nothing new. The rules
 * themselves are SetRules; this class applies them to the realm, inside the caller's
 * transaction.
 */
final class PermissionSets {

    /** A set's description (group attribute). */
    static final String DESCRIPTION = "description";
    /** A set made with nobody in it, until its first person joins: amber, not red (SetRules.warning). */
    static final String WAITING = "sustenaut.access.waiting";
    /** Where a permission came from (role attribute): need, registration or page. */
    static final String SOURCE = "sustenaut.access.source";
    static final List<String> SOURCES = List.of("need", "registration", "page");

    /**
     * The sets the one-time move makes for permissions nobody had put in a set: per role name, a
     * starter description (editable on the page) and, where the role carries none, its source.
     * Kept in permission-set-starters.json, which preview-permission-sets.sh reads too, so the
     * preview and the move cannot disagree. Roles not listed get an empty description and the
     * source "registration".
     */
    static final Map<String, String[]> STARTERS = starters();

    @SuppressWarnings("unchecked")
    private static Map<String, String[]> starters() {
        try (var in = PermissionSets.class.getResourceAsStream("/permission-set-starters.json")) {
            Map<String, Object> read = org.keycloak.util.JsonSerialization.readValue(in, Map.class);
            Map<String, String[]> out = new LinkedHashMap<>();
            read.forEach((name, value) -> {
                if (value instanceof Map<?, ?> m) {
                    out.put(name, new String[] {String.valueOf(m.get("description")), String.valueOf(m.get("source"))});
                }
            });
            return Map.copyOf(out);
        } catch (java.io.IOException | RuntimeException e) {
            throw new IllegalStateException("permission-set-starters.json is missing or not JSON", e);
        }
    }

    private PermissionSets() {}

    // ---- reading -------------------------------------------------------------------------

    /** Every set, by name. */
    static List<GroupModel> sets(RealmModel realm) {
        return realm.getTopLevelGroupsStream().sorted(Comparator.comparing(GroupModel::getName)).toList();
    }

    static GroupModel setNamed(RealmModel realm, String name) {
        return realm.getTopLevelGroupsStream().filter(g -> g.getName().equals(name)).findFirst().orElse(null);
    }

    /** A set by its id; null for anything else, a subgroup included. */
    static GroupModel set(RealmModel realm, String id) {
        GroupModel group = id == null ? null : realm.getGroupById(id);
        return group != null && group.getParentId() == null ? group : null;
    }

    /** Every permission: the roles of each domain's sign-in client, by domain and name. */
    static List<RoleModel> permissions(KeycloakSession session, RealmModel realm) {
        List<RoleModel> out = new ArrayList<>();
        for (String domain : domains(realm)) {
            ClientModel client = TeamAccess.clientOf(session, realm, domain);
            if (client != null) {
                client.getRolesStream().sorted(Comparator.comparing(RoleModel::getName)).forEach(out::add);
            }
        }
        return out;
    }

    /** "domain/role", the page's name for a permission. */
    static String key(RoleModel role) {
        ClientModel client = (ClientModel) role.getContainer();
        return client.getAttribute(DOMAIN) + "/" + role.getName();
    }

    /** A permission from its key; null if there is no such permission. */
    static RoleModel permission(KeycloakSession session, RealmModel realm, String key) {
        int slash = key == null ? -1 : key.indexOf('/');
        if (slash < 0 || !domains(realm).contains(key.substring(0, slash))) {
            return null;
        }
        ClientModel client = TeamAccess.clientOf(session, realm, key.substring(0, slash));
        return client == null ? null : client.getRole(key.substring(slash + 1));
    }

    /** Whether a role is a permission: a role of a domain's sign-in client. */
    static boolean isPermission(KeycloakSession session, RealmModel realm, RoleModel role) {
        if (!role.isClientRole() || !(role.getContainer() instanceof ClientModel client)) {
            return false;
        }
        String domain = client.getAttribute(DOMAIN);
        ClientModel holder = domain == null ? null : TeamAccess.clientOf(session, realm, domain);
        return holder != null && holder.getId().equals(client.getId());
    }

    /** A role of some domain's client, current or revoked: a set may hold these without a warning. */
    static boolean isDomainRole(RoleModel role) {
        return role.isClientRole() && role.getContainer() instanceof ClientModel client && client.getAttribute(DOMAIN) != null;
    }

    static List<RoleModel> permissionsOf(KeycloakSession session, RealmModel realm, GroupModel set) {
        return set.getRoleMappingsStream().filter(r -> isPermission(session, realm, r))
                .sorted(Comparator.comparing(PermissionSets::key)).toList();
    }

    static List<GroupModel> setsHolding(RealmModel realm, RoleModel role) {
        return sets(realm).stream().filter(g -> g.hasDirectRole(role)).toList();
    }

    static List<UserModel> members(KeycloakSession session, RealmModel realm, GroupModel set) {
        return session.users().getGroupMembersStream(realm, set)
                .sorted(Comparator.comparing(u -> String.valueOf(u.getEmail()))).toList();
    }

    static boolean isController(RealmModel realm, UserModel user) {
        RoleModel role = realm.getRole(TeamAccess.CONTROLLER);
        return role != null && user.hasRole(role);
    }

    /** A set's people: members who are switched on and not a controller. */
    static long people(KeycloakSession session, RealmModel realm, GroupModel set) {
        return members(session, realm, set).stream().filter(u -> u.isEnabled() && !isController(realm, u)).count();
    }

    static SetRules.Warning warning(KeycloakSession session, RealmModel realm, GroupModel set) {
        return SetRules.warning(members(session, realm, set).size(), people(session, realm, set),
                "true".equals(set.getFirstAttribute(WAITING)));
    }

    static String description(GroupModel set) {
        String d = set.getFirstAttribute(DESCRIPTION);
        return d == null ? "" : d;
    }

    static String source(RoleModel role) {
        String s = role.getFirstAttribute(SOURCE);
        return s == null || !SOURCES.contains(s) ? "page" : s;
    }

    /** The permissions someone holds directly, not through a set: each is a warning on the page. */
    static List<RoleModel> directPermissions(KeycloakSession session, RealmModel realm, UserModel user) {
        return user.getRoleMappingsStream().filter(r -> isPermission(session, realm, r))
                .sorted(Comparator.comparing(PermissionSets::key)).toList();
    }

    /** Every subgroup under a set, deepest first: each is a warning on the page. */
    static List<GroupModel> subgroups(RealmModel realm) {
        List<GroupModel> out = new ArrayList<>();
        sets(realm).forEach(set -> collect(set, out));
        return out;
    }

    private static void collect(GroupModel group, List<GroupModel> out) {
        group.getSubGroupsStream().forEach(child -> {
            collect(child, out);
            out.add(child);
        });
    }

    /** Roles a set holds that are not permissions (a realm role from the admin console, say): a warning. */
    static List<RoleModel> strayRoles(GroupModel set) {
        return set.getRoleMappingsStream().filter(r -> !isDomainRole(r)).toList();
    }

    // ---- changing ------------------------------------------------------------------------

    /** Whether someone is in the group itself (Keycloak's isMemberOf also counts its subgroups). */
    static boolean inSet(UserModel user, GroupModel group) {
        return user.getGroupsStream().anyMatch(g -> g.getId().equals(group.getId()));
    }

    /** Someone joins a set; a set made with nobody stops waiting once someone other than a controller is in it. */
    static void join(RealmModel realm, UserModel user, GroupModel set) {
        if (!inSet(user, set)) {
            user.joinGroup(set);
        }
        if (!isController(realm, user)) {
            set.removeAttribute(WAITING);
        }
    }

    /** A new set with nobody in it yet (amber until someone joins). */
    static GroupModel makeWaiting(RealmModel realm, String name, String description) {
        GroupModel set = realm.createGroup(name);
        set.setSingleAttribute(DESCRIPTION, description == null ? "" : description);
        set.setSingleAttribute(WAITING, "true");
        return set;
    }

    /**
     * A permission just declared (by a registration, a need or the page) joins the set of its name,
     * made (waiting, with {@code description}) if there is none. A role a set holds already, under
     * another name, stays where it is.
     */
    static String joinOwnSet(RealmModel realm, RoleModel role, String description) {
        GroupModel named = setNamed(realm, role.getName());
        if (named != null) {
            if (named.hasDirectRole(role)) {
                return null;
            }
            named.grantRole(role);
            return "the permission " + role.getName() + " joined the set of its name";
        }
        if (!setsHolding(realm, role).isEmpty()) {
            return null;
        }
        makeWaiting(realm, role.getName(), description).grantRole(role);
        return "made the set " + role.getName() + " for its permission";
    }

    /**
     * A permission declared by code (a registration or a need) with its description: code owns
     * the description from then on, and a need takes over what was added by hand or registered.
     */
    static void declared(RoleModel role, String description, String source) {
        String now = source(role);
        boolean known = role.getFirstAttribute(SOURCE) != null;
        if (!known || "page".equals(now) || "need".equals(source)) {
            role.setSingleAttribute(SOURCE, source);
        }
        if (description != null && !description.isBlank()
                && ("need".equals(source) || !"need".equals(now))) {
            role.setDescription(description.strip());
        }
    }

    /**
     * Moves a person's direct grant of a permission into the set of its name: made with the
     * permission if there is no such set. Null when done, else the reason.
     */
    static String adopt(RealmModel realm, UserModel user, RoleModel role) {
        if (!user.hasDirectRole(role)) {
            return "notThere";
        }
        GroupModel named = setNamed(realm, role.getName());
        if (named == null && sets(realm).size() >= SetRules.MAX_SETS) {
            return "tooManySets";
        }
        if (named == null) {
            named = realm.createGroup(role.getName());
            named.setSingleAttribute(DESCRIPTION, role.getDescription() == null ? "" : role.getDescription());
            named.grantRole(role);
        } else if (!named.hasDirectRole(role)) {
            return "adoptNoSet";
        }
        join(realm, user, named);
        user.deleteRoleMapping(role);
        return null;
    }

    /**
     * Moves a subgroup out from under its set, as the access it gives stands: its members join its
     * parent (they had the parent's permissions) and a set of its own (its name, or the parent's
     * and its name when that is taken) with its own roles; then the subgroup goes. Subgroups under
     * it go first, the same way.
     */
    static String moveSubgroup(RealmModel realm, KeycloakSession session, GroupModel group, Consumer<String> log) {
        for (GroupModel child : group.getSubGroupsStream().toList()) {
            moveSubgroup(realm, session, child, log);
        }
        GroupModel parent = group.getParent();
        if (parent == null) {
            return null;
        }
        String name = group.getName();
        if (setNamed(realm, name) != null) {
            name = parent.getName() + "-" + group.getName();
            for (int i = 2; setNamed(realm, name) != null; i++) {
                name = parent.getName() + "-" + group.getName() + "-" + i;
            }
        }
        List<UserModel> members = session.users().getGroupMembersStream(realm, group).toList();
        List<RoleModel> roles = group.getRoleMappingsStream().toList();
        GroupModel own = null;
        if (!roles.isEmpty()) {
            own = realm.createGroup(name);
            String d = group.getFirstAttribute(DESCRIPTION);
            own.setSingleAttribute(DESCRIPTION, d == null ? "" : d);
            roles.forEach(own::grantRole);
        }
        for (UserModel user : members) {
            if (!inSet(user, parent)) user.joinGroup(parent);
            if (own != null) join(realm, user, own);
            user.leaveGroup(group);
        }
        realm.removeGroup(group);
        log.accept("moved the subgroup " + parent.getName() + "/" + group.getName()
                + (own != null ? " to the set " + own.getName() : " into " + parent.getName()));
        return own == null ? parent.getName() : own.getName();
    }

    // ---- the one-time move ----------------------------------------------------------------

    /**
     * Today's ticks into sets, on Keycloak's start (AccessPageFactory), in a realm with team
     * access; nobody gains or loses anything. Idempotent: a second run changes nothing.
     *
     * <ol>
     *   <li>Each permission in no set: a set of its name, with the starter description (STARTERS;
     *       empty when unknown), waiting for its first person; the permission gets the same
     *       description and, if it has none, its source. A set of its name that has people already
     *       is left alone (they would gain it): the permission stays in no set, a warning. An empty set of
     *       its name takes it and is marked waiting (amber).
     *   <li>Each person holding a permission directly: into the set of its name, then the direct
     *       grant goes; only when that set gives nothing the person lacks, else the grant stays
     *       (a warning on the page).
     *   <li>Each set still marked waiting that has people: no longer waiting, so a set later
     *       emptied shows red "nobody", not amber.
     * </ol>
     *
     * Each step calls {@code log} with one line (and the page's history gets an admin event).
     */
    static int move(KeycloakSession session, RealmModel realm, Consumer<String> log, Mover events) {
        int changes = 0;
        for (RoleModel role : permissions(session, realm)) {
            String[] starter = STARTERS.getOrDefault(role.getName(), new String[] {"", "registration"});
            if (role.getFirstAttribute(SOURCE) == null) {
                role.setSingleAttribute(SOURCE, starter[1]);
            }
            if (!setsHolding(realm, role).isEmpty()) {
                continue;
            }
            if ((role.getDescription() == null || role.getDescription().isBlank()) && !starter[0].isEmpty()) {
                role.setDescription(starter[0]);
            }
            GroupModel named = setNamed(realm, role.getName());
            if (named != null && session.users().getGroupMembersStream(realm, named, 0, 1).findAny().isPresent()) {
                // Its people would gain the permission: left in no set, a warning on the page.
                log.accept("permission sets: left " + key(role) + " in no set: the set of its name has people");
                continue;
            }
            if (named == null) {
                named = makeWaiting(realm, role.getName(), starter[0]);
                log.accept("permission sets: made the set " + role.getName());
                events.set(named, "made the set " + role.getName() + " for its permission");
            } else {
                named.setSingleAttribute(WAITING, "true"); // empty: amber until someone joins, like a set made here
            }
            named.grantRole(role);
            log.accept("permission sets: the set " + role.getName() + " holds " + key(role));
            changes++;
        }
        List<UserModel> users = session.users().searchForUserStream(realm, Map.of()).toList();
        for (UserModel user : users) {
            List<RoleModel> direct = directPermissions(session, realm, user);
            if (direct.isEmpty()) {
                continue;
            }
            Set<String> held = permissions(session, realm).stream().filter(user::hasRole)
                    .map(PermissionSets::key).collect(Collectors.toSet());
            for (RoleModel role : direct) {
                GroupModel named = setNamed(realm, role.getName());
                if (named == null || !named.hasDirectRole(role)
                        || !SetRules.grantsNothingNew(permissionsOf(session, realm, named).stream().map(PermissionSets::key).toList(), held)) {
                    log.accept("permission sets: kept a direct grant of " + key(role) + " to " + user.getId()
                            + ": the set of its name would give more");
                    continue;
                }
                if (!inSet(user, named)) {
                    join(realm, user, named);
                    log.accept("permission sets: " + user.getId() + " joined " + named.getName());
                    events.person(user, "joined the set " + named.getName() + " (moved from a direct grant)");
                }
                user.deleteRoleMapping(role);
                log.accept("permission sets: dropped the direct grant of " + key(role) + " to " + user.getId());
                events.person(user, "dropped the direct grant of " + role.getName() + " (now through the set " + named.getName() + ")");
                changes++;
            }
        }
        for (GroupModel set : sets(realm)) {
            if ("true".equals(set.getFirstAttribute(WAITING)) && people(session, realm, set) > 0) {
                set.removeAttribute(WAITING); // has people: once emptied it is red, not amber
                log.accept("permission sets: the set " + set.getName() + " has people; no longer waiting");
                changes++;
            }
        }
        return changes;
    }

    /** Where the move writes its history: admin events, or nothing in a test. */
    interface Mover {
        void set(GroupModel set, String what);

        void person(UserModel user, String what);
    }

    /** For each permission, how many sets hold it. */
    static Map<String, Long> holding(KeycloakSession session, RealmModel realm) {
        Map<String, Long> out = new LinkedHashMap<>();
        for (GroupModel set : sets(realm)) {
            permissionsOf(session, realm, set).forEach(r -> out.merge(key(r), 1L, Long::sum));
        }
        return out;
    }

    static Stream<UserModel> everyone(KeycloakSession session, RealmModel realm, int max) {
        return session.users().searchForUserStream(realm, Map.of(), 0, max);
    }
}
