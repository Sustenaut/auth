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

    // ---- the one-time move ----------------------------------------------------------------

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
