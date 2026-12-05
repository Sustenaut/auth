package eu.sustenaut.auth;

import static eu.sustenaut.auth.AppRegistration.*;

import jakarta.ws.rs.Consumes;
import jakarta.ws.rs.GET;
import jakarta.ws.rs.POST;
import jakarta.ws.rs.Path;
import jakarta.ws.rs.Produces;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.MultivaluedMap;
import jakarta.ws.rs.core.Response;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;
import org.jboss.logging.Logger;
import org.keycloak.authentication.actiontoken.execactions.ExecuteActionsActionToken;
import org.keycloak.common.util.Time;
import org.keycloak.email.EmailException;
import org.keycloak.events.EventStoreProvider;
import org.keycloak.events.admin.AdminEvent;
import org.keycloak.events.admin.AuthDetails;
import org.keycloak.events.admin.OperationType;
import org.keycloak.events.admin.ResourceType;
import org.keycloak.forms.login.LoginFormsProvider;
import org.keycloak.models.ClientModel;
import org.keycloak.models.Constants;
import org.keycloak.models.GroupModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.RoleModel;
import org.keycloak.models.UserModel;
import org.keycloak.models.UserSessionModel;
import org.keycloak.models.utils.KeycloakModelUtils;
import org.keycloak.services.managers.AuthenticationManager;
import org.keycloak.services.resource.RealmResourceProvider;
import org.keycloak.services.resources.LoginActionsService;
import org.keycloak.urls.UrlType;
import org.keycloak.util.JsonSerialization;

/**
 * /realms/&lt;realm&gt;/access: who may use which team service, by permission sets
 * (PermissionSets, SetRules), for a controller only, in a realm with access enabled (404
 * elsewhere). Three tabs, each its own address: /access/users (also /access), /access/permissions
 * and /access/sets. Signed in through the realm's own browser flow: no session sends the browser
 * through the client team-access (realm/team.json), which comes back here; the session cookie is
 * what counts, the code is thrown away. Someone else signed in gets a refusal. Plain forms, no
 * script; each change acts on one person or one set.
 *
 * <p>Every change is a POST with the session's own token (a note on the user session) and, as
 * browsers send it, an Origin of this server's address. The rules are checked here, inside the
 * request's own transaction, so a stale page, two controllers at once or a script cannot break
 * them; a refusal names its reason. Each change is written to the realm's admin events (with the
 * admin API's own changes, so the admin console's and the scripts' show too), which is the page's
 * history per person; they are kept a year (adminEventsExpiration, realm/team.json).
 *
 * <p>People get permissions only by joining sets; the page grants no role to anyone directly. A
 * direct grant (the admin console, an old script) or a subgroup shows as a warning, with a button
 * that moves it into the matching set. "Remove person" takes them out of every set, takes every
 * role (controller too), ends all their sessions and switches the account off with the stamp
 * FamilyRemoval's daily job deletes it by 30 days later; putting them back before then restores the
 * account, passkeys included, in no set. A controller cannot remove themself, so there is always
 * one left.
 */
public class AccessPage implements RealmResourceProvider {

    private static final Logger LOG = Logger.getLogger(AccessPage.class);
    private static final SecureRandom RANDOM = new SecureRandom();
    private static final String CSRF_NOTE = "sustenaut.access.csrf";
    static final String LOGIN_CLIENT = "team-access";
    private static final String PASSKEY_SETUP = "webauthn-register-passwordless";
    private static final DateTimeFormatter WHEN = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm 'UTC'").withZone(ZoneOffset.UTC);
    private static final DateTimeFormatter DAY = DateTimeFormatter.ofPattern("yyyy-MM-dd").withZone(ZoneOffset.UTC);
    private static final int HISTORY = 30;
    private static final int MAX_PEOPLE = 500;
    static final List<String> TABS = List.of("users", "permissions", "sets");

    private final KeycloakSession session;

    AccessPage(KeycloakSession session) {
        this.session = session;
    }

    @Override
    public Object getResource() {
        return this;
    }

    @Override
    public void close() {}

    // ---- the tabs ------------------------------------------------------------------------

    @GET
    @Produces(MediaType.TEXT_HTML)
    public Response page() {
        return view("users");
    }

    @GET
    @Path("users")
    @Produces(MediaType.TEXT_HTML)
    public Response users() {
        return view("users");
    }

    @GET
    @Path("permissions")
    @Produces(MediaType.TEXT_HTML)
    public Response permissionsTab() {
        return view("permissions");
    }

    @GET
    @Path("sets")
    @Produces(MediaType.TEXT_HTML)
    public Response setsTab() {
        return view("sets");
    }

    private Response view(String tab) {
        RealmModel realm = session.getContext().getRealm();
        if (!TeamAccess.enabled(realm)) {
            return Response.status(404).build();
        }
        var query = session.getContext().getUri().getQueryParameters();
        AuthenticationManager.AuthResult auth = AuthenticationManager.authenticateIdentityCookie(session, realm, true);
        if (auth == null) {
            return Response.seeOther(signIn(realm)).build();
        }
        if (query.containsKey("code") || query.containsKey("error")) {
            return Response.seeOther(URI.create(self(realm) + "/" + tab)).build(); // back from the sign-in: a clean address
        }
        if (!PermissionSets.isController(realm, auth.getUser())) {
            LOG.info("access page: refused someone without the controller role");
            return html(403, form(realm, auth.getUser()).setAttribute("refused", true).setAttribute("tab", tab));
        }
        String done = query.getFirst("done");
        LoginFormsProvider form = form(realm, auth.getUser())
                .setAttribute("refused", false)
                .setAttribute("tab", tab)
                .setAttribute("csrf", csrf(auth.getSession()))
                .setAttribute("done", done != null && done.matches("[a-zA-Z]{1,30}") ? done : "")
                .setAttribute("me", auth.getUser().getId())
                .setAttribute("domains", domains(realm));

        List<UserModel> everyone = session.users().searchForUserStream(realm, Map.of(), 0, MAX_PEOPLE)
                .sorted(Comparator.comparing(u -> String.valueOf(u.getEmail()))).toList();
        List<GroupModel> sets = PermissionSets.sets(realm);
        List<RoleModel> permissions = PermissionSets.permissions(session, realm);
        Map<String, Long> holding = PermissionSets.holding(session, realm);
        form.setAttribute("warnings", warnings(realm, everyone, sets))
                .setAttribute("setNames", sets.stream().map(g -> Map.of("id", g.getId(), "name", g.getName())).toList())
                .setAttribute("counts", Map.of("users", everyone.size(), "permissions", permissions.size(), "sets", sets.size()));
        switch (tab) {
            case "permissions" -> form.setAttribute("permissions", permissions.stream().map(r -> permission(realm, r, sets)).toList());
            case "sets" -> {
                List<Map<String, Object>> cards = sets.stream().map(g -> card(realm, g, permissions, everyone, holding)).toList();
                form.setAttribute("sets", cards)
                        .setAttribute("allPermissions", permissions.stream().map(AccessPage::chip).toList())
                        .setAttribute("candidates", everyone.stream().filter(u -> u.isEnabled() && !isRegistrant(realm, u)
                                && !PermissionSets.isController(realm, u)).map(u -> Map.of("id", u.getId(), "email", String.valueOf(u.getEmail()))).toList())
                        .setAttribute("maxSets", SetRules.MAX_SETS);
            }
            default -> {
                List<Map<String, Object>> people = new ArrayList<>();
                List<Map<String, Object>> apart = new ArrayList<>();
                everyone.forEach(user -> (isRegistrant(realm, user) ? apart : people).add(person(realm, user, sets)));
                form.setAttribute("people", people).setAttribute("registrants", apart);
            }
        }
        return html(200, form);
    }

    // ---- users ---------------------------------------------------------------------------

    /** Someone joins a set. */
    @POST
    @Path("join")
    @Consumes(MediaType.APPLICATION_FORM_URLENCODED)
    public Response join() {
        return change((realm, me, form) -> {
            UserModel user = target(realm, form);
            GroupModel set = PermissionSets.set(realm, form.getFirst("set"));
            if (user == null || set == null) {
                return "gone";
            }
            if (isRegistrant(realm, user)) {
                return refused("join", "registrant", user.getId());
            }
            if (!user.isEnabled()) {
                return "personRemoved";
            }
            if (PermissionSets.inSet(user, set)) {
                return "alreadyIn";
            }
            PermissionSets.join(realm, user, set);
            history(realm, me, user, OperationType.CREATE, "joined the set " + set.getName());
            return "joined";
        });
    }

    /** Someone leaves a set; refused when they are its last person other than a controller. */
    @POST
    @Path("leave")
    @Consumes(MediaType.APPLICATION_FORM_URLENCODED)
    public Response leave() {
        return change((realm, me, form) -> {
            UserModel user = target(realm, form);
            GroupModel set = PermissionSets.set(realm, form.getFirst("set"));
            if (user == null || set == null) {
                return "gone";
            }
            if (!PermissionSets.inSet(user, set)) {
                return "notIn";
            }
            boolean controller = PermissionSets.isController(realm, user);
            long others = PermissionSets.members(session, realm, set).stream()
                    .filter(u -> !u.getId().equals(user.getId()) && u.isEnabled() && !PermissionSets.isController(realm, u)).count();
            String why = SetRules.takePersonOut(controller || !user.isEnabled(), others);
            if (why != null) {
                return refused("leave", why, set.getName());
            }
            user.leaveGroup(set);
            history(realm, me, user, OperationType.DELETE, "left the set " + set.getName());
            return "left";
        });
    }

    /** Moves someone's direct grant of a permission into the set of its name. */
    @POST
    @Path("adopt")
    @Consumes(MediaType.APPLICATION_FORM_URLENCODED)
    public Response adopt() {
        return change((realm, me, form) -> {
            UserModel user = target(realm, form);
            RoleModel role = PermissionSets.permission(session, realm, form.getFirst("permission"));
            if (user == null || role == null) {
                return "gone";
            }
            String why = PermissionSets.adopt(realm, user, role);
            if (why != null) {
                return refused("adopt", why, user.getId());
            }
            history(realm, me, user, OperationType.UPDATE, "moved the direct grant of " + role.getName() + " into the set " + role.getName());
            return "adopted";
        });
    }

    /**
     * Out of every set, every role (controller too) and every session, the account off (kept 30
     * days). Always allowed (it is the security action): a set it leaves empty shows red.
     */
    @POST
    @Path("remove")
    @Consumes(MediaType.APPLICATION_FORM_URLENCODED)
    public Response remove() {
        return change((realm, me, form) -> {
            UserModel user = target(realm, form);
            if (user == null) {
                return "gone";
            }
            if (isRegistrant(realm, user)) {
                return refused("remove", "registrant", user.getId());
            }
            if (user.getId().equals(me.getId())) {
                return "notYourself";
            }
            user.getGroupsStream().toList().forEach(user::leaveGroup);
            user.getRoleMappingsStream()
                    .filter(r -> r.isClientRole() || TeamAccess.CONTROLLER.equals(r.getName()))
                    .toList().forEach(user::deleteRoleMapping);
            FamilyRemoval.endSessions(session, realm, user);
            if (user.isEnabled()) {
                user.setEnabled(false);
                user.setSingleAttribute(REMOVED_AT, Long.toString(Time.currentTime()));
            }
            history(realm, me, user, OperationType.DELETE, "removed: out of every set, signed out and switched off");
            return "removed";
        });
    }

    /** A removed person back: the account as it was (passkeys too), in no set, a new invitation. */
    @POST
    @Path("restore")
    @Consumes(MediaType.APPLICATION_FORM_URLENCODED)
    public Response restore() {
        return change((realm, me, form) -> {
            UserModel user = target(realm, form);
            if (user == null) {
                return "gone";
            }
            user.setEnabled(true);
            user.removeAttribute(REMOVED_AT);
            history(realm, me, user, OperationType.UPDATE, "put back");
            return invite(realm, user) ? "restored" : "notSent";
        });
    }

    /** Sends someone's invitation again (a new phone, say). */
    @POST
    @Path("resend")
    @Consumes(MediaType.APPLICATION_FORM_URLENCODED)
    public Response resend() {
        return change((realm, me, form) -> {
            UserModel user = target(realm, form);
            if (user == null) {
                return "gone";
            }
            if (!user.isEnabled()) {
                return "personRemoved";
            }
            history(realm, me, user, OperationType.ACTION, "sent the invitation again");
            return invite(realm, user) ? "invited" : "notSent";
        });
    }

    /** Email, names, sets ticked: an account if there is none (verified: the controller vouches), and the invitation. */
    @POST
    @Path("invite")
    @Consumes(MediaType.APPLICATION_FORM_URLENCODED)
    public Response inviteSomeone() {
        return change((realm, me, form) -> {
            String email = form.getFirst("email") == null ? "" : form.getFirst("email").trim().toLowerCase(Locale.ROOT);
            if (!email.matches("^[a-z0-9._%+-]+@([a-z0-9-]+\\.)+[a-z]{2,}$")) {
                return "badEmail";
            }
            String first;
            String last;
            try {
                first = AppRegistrationResource.text(form.getFirst("first_name"), "first_name", 80, false);
                last = AppRegistrationResource.text(form.getFirst("last_name"), "last_name", 80, false);
            } catch (IllegalArgumentException e) {
                return "badName";
            }
            List<GroupModel> ticked = new ArrayList<>();
            for (String id : form.get("set") == null ? List.<String>of() : form.get("set")) {
                GroupModel set = PermissionSets.set(realm, id);
                if (set == null) {
                    return "gone";
                }
                ticked.add(set);
            }
            UserModel user = session.users().getUserByEmail(realm, email);
            if (user != null && isRegistrant(realm, user)) {
                return refused("invite", "registrant", user.getId());
            }
            if (user == null) {
                user = session.users().addUser(realm, email);
                user.setEmail(email);
                user.setEmailVerified(true);
                user.setEnabled(true);
                if (first != null) user.setFirstName(first);
                if (last != null) user.setLastName(last);
            } else if (!user.isEnabled()) {
                user.setEnabled(true);
                user.removeAttribute(REMOVED_AT);
            }
            history(realm, me, user, OperationType.CREATE, "invited");
            for (GroupModel set : ticked) {
                if (!PermissionSets.inSet(user, set)) {
                    PermissionSets.join(realm, user, set);
                    history(realm, me, user, OperationType.CREATE, "joined the set " + set.getName());
                }
            }
            return invite(realm, user) ? "invited" : "notSent";
        });
    }

    // ---- permissions ---------------------------------------------------------------------

    /**
     * A permission added by hand (source "page"), on the domain's client or, before it registers, a
     * placeholder: into the sets ticked, its own set (same name, made if missing) when asked, and
     * always the set that already has its name.
     */
    @POST
    @Path("permission-add")
    @Consumes(MediaType.APPLICATION_FORM_URLENCODED)
    public Response addPermission() {
        return change((realm, me, form) -> {
            String domain = form.getFirst("domain");
            String name = form.getFirst("name") == null ? "" : form.getFirst("name").trim();
            String description = form.getFirst("description") == null ? "" : form.getFirst("description").strip();
            if (domain == null || !domains(realm).contains(domain) || !TeamAccess.validRole(name)) {
                return "badRole";
            }
            String why = SetRules.description(description, false);
            if (why != null) {
                return why;
            }
            List<GroupModel> chosen = new ArrayList<>();
            for (String id : form.get("set") == null ? List.<String>of() : form.get("set")) {
                GroupModel set = PermissionSets.set(realm, id);
                if (set == null) {
                    return "gone";
                }
                chosen.add(set);
            }
            boolean own = "on".equals(form.getFirst("own"));
            GroupModel named = PermissionSets.setNamed(realm, name);
            why = SetRules.newPermission(chosen.size(), own, named != null);
            if (why != null) {
                return why;
            }
            if (named == null && own && PermissionSets.sets(realm).size() >= SetRules.MAX_SETS) {
                return "tooManySets";
            }
            ClientModel existing = TeamAccess.clientOf(session, realm, domain);
            if (existing != null && existing.getRole(name) != null) {
                return "permissionExists";
            }
            if (existing != null && existing.getRolesStream().count() >= TeamAccess.MAX_ROLES) {
                return "tooManyPermissions";
            }
            ClientModel client = TeamAccess.clientOrPlaceholder(session, realm, domain);
            RoleModel role = client.addRole(name);
            role.setSingleAttribute(PermissionSets.SOURCE, "page");
            if (!description.isEmpty()) {
                role.setDescription(description);
            }
            TeamAccess.ensureMapper(client);
            if (named != null || own) {
                PermissionSets.joinOwnSet(realm, role, description);
            }
            chosen.stream().filter(g -> !g.hasDirectRole(role)).forEach(g -> g.grantRole(role));
            history(realm, me, "roles/" + PermissionSets.key(role), "added the permission " + PermissionSets.key(role));
            LOG.infof("access page: the permission %s added on %s", name, domain);
            return "permissionAdded";
        });
    }

    /** A permission joins a set. */
    @POST
    @Path("permission-join")
    @Consumes(MediaType.APPLICATION_FORM_URLENCODED)
    public Response permissionJoin() {
        return change((realm, me, form) -> {
            RoleModel role = PermissionSets.permission(session, realm, form.getFirst("permission"));
            GroupModel set = PermissionSets.set(realm, form.getFirst("set"));
            if (role == null || set == null) {
                return "gone";
            }
            if (set.hasDirectRole(role)) {
                return "alreadyIn";
            }
            set.grantRole(role);
            history(realm, me, "groups/" + set.getId(), "the set " + set.getName() + " got " + PermissionSets.key(role));
            return "permissionJoined";
        });
    }

    /** A permission leaves a set; refused when it is the permission's last set. */
    @POST
    @Path("permission-leave")
    @Consumes(MediaType.APPLICATION_FORM_URLENCODED)
    public Response permissionLeave() {
        return change((realm, me, form) -> {
            RoleModel role = PermissionSets.permission(session, realm, form.getFirst("permission"));
            GroupModel set = PermissionSets.set(realm, form.getFirst("set"));
            if (role == null || set == null) {
                return "gone";
            }
            if (!set.hasDirectRole(role)) {
                return "notIn";
            }
            String why = SetRules.takePermissionOut(PermissionSets.setsHolding(realm, role).size());
            if (why != null) {
                return refused("permission-leave", why, PermissionSets.key(role));
            }
            set.deleteRoleMapping(role);
            history(realm, me, "groups/" + set.getId(), "the set " + set.getName() + " lost " + PermissionSets.key(role));
            return "permissionLeft";
        });
    }

    /** A permission's description, unless code declares it (source need). */
    @POST
    @Path("permission-describe")
    @Consumes(MediaType.APPLICATION_FORM_URLENCODED)
    public Response describe() {
        return change((realm, me, form) -> {
            RoleModel role = PermissionSets.permission(session, realm, form.getFirst("permission"));
            if (role == null) {
                return "gone";
            }
            if ("need".equals(PermissionSets.source(role))) {
                return "describedByCode";
            }
            String text = form.getFirst("description") == null ? "" : form.getFirst("description").strip();
            String why = SetRules.description(text, false);
            if (why != null) {
                return why;
            }
            role.setDescription(text);
            history(realm, me, "roles/" + PermissionSets.key(role), "described " + PermissionSets.key(role));
            return "described";
        });
    }

    // ---- sets ----------------------------------------------------------------------------

    /** A new set: name, description, at least one permission, a first person other than a controller. */
    @POST
    @Path("set-new")
    @Consumes(MediaType.APPLICATION_FORM_URLENCODED)
    public Response newSet() {
        return change((realm, me, form) -> {
            String name = form.getFirst("name") == null ? "" : form.getFirst("name").trim();
            String description = form.getFirst("description") == null ? "" : form.getFirst("description").strip();
            List<RoleModel> roles = new ArrayList<>();
            for (String key : form.get("permission") == null ? List.<String>of() : form.get("permission")) {
                RoleModel role = PermissionSets.permission(session, realm, key);
                if (role == null) {
                    return "gone";
                }
                roles.add(role);
            }
            String userId = form.getFirst("user");
            UserModel first = userId == null || userId.isBlank() ? null : session.users().getUserById(realm, userId);
            boolean namesPermission = PermissionSets.permissions(session, realm).stream().anyMatch(r -> r.getName().equals(name));
            String why = SetRules.newSet(name, PermissionSets.setNamed(realm, name) != null, namesPermission,
                    roles.stream().anyMatch(r -> r.getName().equals(name)), description, roles.size(),
                    first != null, first != null && PermissionSets.isController(realm, first),
                    first != null && first.isEnabled() && !isRegistrant(realm, first), PermissionSets.sets(realm).size());
            if (why != null) {
                return refused("set-new", why, name);
            }
            GroupModel set = realm.createGroup(name);
            set.setSingleAttribute(PermissionSets.DESCRIPTION, description);
            roles.forEach(set::grantRole);
            PermissionSets.join(realm, first, set);
            history(realm, me, "groups/" + set.getId(), "made the set " + name);
            history(realm, me, first, OperationType.CREATE, "joined the set " + name);
            return "setMade";
        });
    }

    /** A set's name and description. */
    @POST
    @Path("set-edit")
    @Consumes(MediaType.APPLICATION_FORM_URLENCODED)
    public Response editSet() {
        return change((realm, me, form) -> {
            GroupModel set = PermissionSets.set(realm, form.getFirst("set"));
            if (set == null) {
                return "gone";
            }
            String name = form.getFirst("name") == null ? "" : form.getFirst("name").trim();
            String description = form.getFirst("description") == null ? "" : form.getFirst("description").strip();
            GroupModel other = PermissionSets.setNamed(realm, name);
            String why = SetRules.name(name, other != null && !other.getId().equals(set.getId()),
                    PermissionSets.permissions(session, realm).stream().anyMatch(r -> r.getName().equals(name)),
                    PermissionSets.permissionsOf(session, realm, set).stream().anyMatch(r -> r.getName().equals(name)));
            if (why == null) why = SetRules.description(description, true);
            if (why != null) {
                return refused("set-edit", why, set.getName());
            }
            String was = set.getName();
            set.setName(name);
            set.setSingleAttribute(PermissionSets.DESCRIPTION, description);
            history(realm, me, "groups/" + set.getId(), was.equals(name) ? "described the set " + name : "renamed the set " + was + " to " + name);
            return "setEdited";
        });
    }

    /** Deletes a set; refused while it holds a permission no other set holds. */
    @POST
    @Path("set-delete")
    @Consumes(MediaType.APPLICATION_FORM_URLENCODED)
    public Response deleteSet() {
        return change((realm, me, form) -> {
            GroupModel set = PermissionSets.set(realm, form.getFirst("set"));
            if (set == null) {
                return "gone";
            }
            List<Long> holding = PermissionSets.permissionsOf(session, realm, set).stream()
                    .map(r -> (long) PermissionSets.setsHolding(realm, r).size()).toList();
            String why = SetRules.deleteSet(holding);
            if (why != null) {
                return refused("set-delete", why, set.getName());
            }
            for (UserModel user : PermissionSets.members(session, realm, set)) {
                history(realm, me, user, OperationType.DELETE, "left the set " + set.getName() + " (deleted)");
            }
            history(realm, me, "groups/" + set.getId(), "deleted the set " + set.getName());
            realm.removeGroup(set);
            return "setDeleted";
        });
    }

    /** Moves a subgroup (made in the admin console) out from under its set, keeping everyone's access. */
    @POST
    @Path("subgroup-move")
    @Consumes(MediaType.APPLICATION_FORM_URLENCODED)
    public Response moveSubgroup() {
        return change((realm, me, form) -> {
            String id = form.getFirst("group");
            GroupModel group = id == null ? null : realm.getGroupById(id);
            if (group == null || group.getParentId() == null) {
                return "gone";
            }
            PermissionSets.moveSubgroup(realm, session, group, line -> {
                LOG.info("access page: " + line);
                history(realm, me, "groups/" + group.getId(), line);
            });
            return "subgroupMoved";
        });
    }

    // ---- the change ----------------------------------------------------------------------

    private interface Change {
        String run(RealmModel realm, UserModel me, MultivaluedMap<String, String> form);
    }

    /**
     * A controller's change, with the session's token, from this server's own page; else refused,
     * unchanged. Back to the tab the form names, saying what happened.
     */
    private Response change(Change change) {
        RealmModel realm = session.getContext().getRealm();
        if (!TeamAccess.enabled(realm)) {
            return Response.status(404).build();
        }
        AuthenticationManager.AuthResult auth = AuthenticationManager.authenticateIdentityCookie(session, realm, true);
        if (auth == null) {
            return Response.seeOther(signIn(realm)).build();
        }
        if (!PermissionSets.isController(realm, auth.getUser())) {
            LOG.info("access page: a change refused: no controller role");
            return Response.status(403).type(MediaType.TEXT_PLAIN).entity("Only a controller can change access.\n").build();
        }
        MultivaluedMap<String, String> form = session.getContext().getHttpRequest().getDecodedFormParameters();
        String origin = session.getContext().getRequestHeaders().getHeaderString("Origin");
        String note = auth.getSession().getNote(CSRF_NOTE);
        String given = form.getFirst("csrf");
        if ((origin != null && !origin.equals(origin(realm))) || note == null || given == null
                || !MessageDigest.isEqual(note.getBytes(StandardCharsets.UTF_8), given.getBytes(StandardCharsets.UTF_8))) {
            LOG.warn("access page: a change refused: wrong token or origin");
            return Response.status(403).type(MediaType.TEXT_PLAIN).entity("This form has expired; open the page again.\n").build();
        }
        String done = change.run(realm, auth.getUser(), form);
        String asked = form.getFirst("tab");
        String tab = asked != null && TABS.contains(asked) ? asked : "users";
        return Response.seeOther(URI.create(self(realm) + "/" + tab + "?done=" + done)).build();
    }

    /** A change refused for a reason the page names (never a bare "Nothing changed."), and logged. */
    private static String refused(String change, String why, String what) {
        LOG.infof("access page: %s refused for %s: %s", change, what, why);
        return why;
    }

    // ---- what the page shows -------------------------------------------------------------

    /**
     * The warnings at the top of every tab: sets with nobody or only a controller, a permission in no
     * set, direct grants, subgroups, stray roles.
     */
    private List<Map<String, Object>> warnings(RealmModel realm, List<UserModel> everyone, List<GroupModel> sets) {
        List<Map<String, Object>> out = new ArrayList<>();
        for (GroupModel set : sets) {
            SetRules.Warning warning = PermissionSets.warning(session, realm, set);
            if (warning != null) {
                out.add(Map.of("kind", warning == SetRules.Warning.NOBODY ? "nobody" : "onlyController", "set", set.getName(), "setId", set.getId()));
            }
            for (RoleModel stray : PermissionSets.strayRoles(set)) {
                out.add(Map.of("kind", "stray", "set", set.getName(), "role", stray.getName()));
            }
        }
        Map<String, Long> holding = PermissionSets.holding(session, realm);
        for (RoleModel role : PermissionSets.permissions(session, realm)) {
            if (holding.getOrDefault(PermissionSets.key(role), 0L) == 0) {
                out.add(Map.of("kind", "orphan", "permission", PermissionSets.key(role), "name", role.getName()));
            }
        }
        for (UserModel user : everyone) {
            for (RoleModel role : PermissionSets.directPermissions(session, realm, user)) {
                out.add(Map.of("kind", "direct", "email", String.valueOf(user.getEmail()), "user", user.getId(),
                        "permission", PermissionSets.key(role), "name", role.getName()));
            }
        }
        for (GroupModel group : PermissionSets.subgroups(realm)) {
            out.add(Map.of("kind", "subgroup", "path", path(group), "group", group.getId()));
        }
        return out;
    }

    private static String path(GroupModel group) {
        return group.getParent() == null ? group.getName() : path(group.getParent()) + "/" + group.getName();
    }

    private Map<String, Object> person(RealmModel realm, UserModel user, List<GroupModel> sets) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("id", user.getId());
        out.put("email", String.valueOf(user.getEmail()));
        out.put("name", ((user.getFirstName() == null ? "" : user.getFirstName()) + " "
                + (user.getLastName() == null ? "" : user.getLastName())).trim());
        out.put("status", status(user));
        String removed = user.getFirstAttribute(REMOVED_AT);
        out.put("deleteOn", !user.isEnabled() && removed != null && removed.matches("\\d+")
                ? DAY.format(Instant.ofEpochSecond(Long.parseLong(removed) + DELETE_AFTER_SECONDS)) : "");
        out.put("controller", PermissionSets.isController(realm, user));
        Set<String> in = user.getGroupsStream().map(GroupModel::getId).collect(Collectors.toSet());
        out.put("sets", sets.stream().filter(g -> in.contains(g.getId())).map(g -> Map.of("id", g.getId(), "name", g.getName())).toList());
        out.put("joinable", sets.stream().filter(g -> !in.contains(g.getId())).map(g -> Map.of("id", g.getId(), "name", g.getName())).toList());
        out.put("direct", PermissionSets.directPermissions(session, realm, user).stream().map(AccessPage::chip).toList());
        out.put("history", history(realm, user));
        return out;
    }

    private static Map<String, String> chip(RoleModel role) {
        return Map.of("key", PermissionSets.key(role), "label", role.getName(),
                "domain", PermissionSets.key(role).substring(0, PermissionSets.key(role).indexOf('/')));
    }

    private Map<String, Object> permission(RealmModel realm, RoleModel role, List<GroupModel> sets) {
        Map<String, Object> out = new LinkedHashMap<>(chip(role));
        out.put("description", role.getDescription() == null ? "" : role.getDescription());
        out.put("source", PermissionSets.source(role));
        out.put("sets", sets.stream().filter(g -> g.hasDirectRole(role)).map(g -> Map.of("id", g.getId(), "name", g.getName())).toList());
        out.put("addable", sets.stream().filter(g -> !g.hasDirectRole(role)).map(g -> Map.of("id", g.getId(), "name", g.getName())).toList());
        return out;
    }

    private Map<String, Object> card(RealmModel realm, GroupModel set, List<RoleModel> permissions, List<UserModel> everyone,
            Map<String, Long> holding) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("id", set.getId());
        out.put("name", set.getName());
        out.put("description", PermissionSets.description(set));
        List<RoleModel> held = PermissionSets.permissionsOf(session, realm, set);
        Set<String> heldKeys = held.stream().map(PermissionSets::key).collect(Collectors.toSet());
        out.put("permissions", held.stream().map(r -> {
            Map<String, Object> chip = new LinkedHashMap<>(chip(r));
            chip.put("only", holding.getOrDefault(PermissionSets.key(r), 0L) <= 1);
            return chip;
        }).toList());
        out.put("addablePermissions", permissions.stream().filter(r -> !heldKeys.contains(PermissionSets.key(r))).map(AccessPage::chip).toList());
        List<UserModel> members = PermissionSets.members(session, realm, set);
        Set<String> memberIds = members.stream().map(UserModel::getId).collect(Collectors.toSet());
        out.put("people", members.stream().map(u -> Map.of("id", u.getId(), "email", String.valueOf(u.getEmail()),
                "status", status(u), "controller", PermissionSets.isController(realm, u))).toList());
        out.put("addablePeople", everyone.stream().filter(u -> !memberIds.contains(u.getId()) && u.isEnabled() && !isRegistrant(realm, u))
                .map(u -> Map.of("id", u.getId(), "email", String.valueOf(u.getEmail()))).toList());
        SetRules.Warning warning = PermissionSets.warning(session, realm, set);
        out.put("warning", warning == null ? "" : warning == SetRules.Warning.NOBODY ? "nobody" : "onlyController");
        return out;
    }

    /** invited (never signed in, no passkey yet), active, or removed (switched off). */
    static String status(boolean enabled, boolean signedIn, boolean hasCredential) {
        return !enabled ? "removed" : signedIn || hasCredential ? "active" : "invited";
    }

    private String status(UserModel user) {
        return status(user.isEnabled(), user.getFirstAttribute(SIGNED_IN) != null,
                user.credentialManager().getStoredCredentialsStream().findAny().isPresent());
    }

    private UserModel target(RealmModel realm, MultivaluedMap<String, String> form) {
        String id = form.getFirst("user");
        return id == null ? null : session.users().getUserById(realm, id);
    }

    /** var.team_registrant, or whoever registered the domain's client: they are in no set. */
    private boolean isRegistrant(RealmModel realm, UserModel user) {
        String email = user.getEmail();
        if (email == null || PermissionSets.isController(realm, user)) {
            return false;
        }
        return email.equalsIgnoreCase(realm.getAttribute(TeamAccess.REGISTRANT))
                || domains(realm).stream().map(d -> TeamAccess.clientOf(session, realm, d))
                        .anyMatch(c -> c != null && email.equalsIgnoreCase(c.getAttribute(EMAIL)));
    }

    private boolean invite(RealmModel realm, UserModel user) {
        // The link's "back to" page is the domain's client, when it has one that is switched on.
        ClientModel client = domains(realm).stream().map(d -> TeamAccess.clientOf(session, realm, d))
                .filter(c -> c != null && c.isEnabled()).findFirst().orElse(null);
        String clientId = client != null ? client.getClientId() : DEVICE_CLIENT;
        int expiration = Time.currentTime() + (int) AppRegistrationResource.INVITE_SECONDS;
        ExecuteActionsActionToken token = new ExecuteActionsActionToken(user.getId(), user.getEmail(), expiration,
                List.of(PASSKEY_SETUP), null, clientId);
        var link = LoginActionsService.actionTokenProcessor(session.getContext().getUri());
        link.queryParam("key", token.serialize(session, realm, session.getContext().getUri()));
        try {
            TenantEmail mail = new TenantEmail(session, client);
            mail.setUser(user);
            mail.setAttribute(Constants.TEMPLATE_ATTR_REQUIRED_ACTIONS, token.getRequiredActions());
            mail.sendInvitation(link.build(realm.getName()).toString(), AppRegistrationResource.INVITE_SECONDS / 60);
            return true;
        } catch (EmailException e) {
            LOG.warn("access page: an invitation could not be sent", e);
            return false;
        }
    }

    // ---- history -------------------------------------------------------------------------

    private void history(RealmModel realm, UserModel me, UserModel user, OperationType operation, String what) {
        write(session, realm, me, operation, ResourceType.USER, "users/" + user.getId(), what);
    }

    private void history(RealmModel realm, UserModel me, String path, String what) {
        write(session, realm, me, OperationType.UPDATE, path.startsWith("groups/") ? ResourceType.GROUP : ResourceType.CLIENT_ROLE, path, what);
    }

    /** History written without a controller: the one-time move on start. */
    static void history(KeycloakSession session, RealmModel realm, UserModel me, String path, String what) {
        write(session, realm, me, OperationType.UPDATE, path.startsWith("users/") ? ResourceType.USER : ResourceType.GROUP, path, what);
    }

    private static void write(KeycloakSession session, RealmModel realm, UserModel me, OperationType operation,
            ResourceType type, String path, String what) {
        EventStoreProvider store = session.getProvider(EventStoreProvider.class);
        if (store == null) {
            return;
        }
        AdminEvent event = new AdminEvent();
        event.setId(KeycloakModelUtils.generateId());
        event.setTime(System.currentTimeMillis());
        event.setRealmId(realm.getId());
        event.setRealmName(realm.getName());
        event.setOperationType(operation);
        event.setResourceType(type);
        event.setResourcePath(path);
        AuthDetails details = new AuthDetails();
        details.setRealmId(realm.getId());
        details.setUserId(me == null ? null : me.getId());
        if (me != null && session.getContext().getConnection() != null) {
            details.setIpAddress(session.getContext().getConnection().getRemoteAddr());
        }
        event.setAuthDetails(details);
        try {
            event.setRepresentation(JsonSerialization.writeValueAsString(Map.of("access", what,
                    "by", me == null ? "the move to permission sets" : String.valueOf(me.getEmail()))));
        } catch (java.io.IOException e) {
            throw new IllegalStateException(e);
        }
        store.onEvent(event, true);
    }

    private List<Map<String, String>> history(RealmModel realm, UserModel user) {
        EventStoreProvider store = session.getProvider(EventStoreProvider.class);
        if (store == null) {
            return List.of();
        }
        return store.createAdminQuery().realm(realm.getId()).resourcePath("users/" + user.getId() + "*")
                .orderByDescTime().maxResults(HISTORY).getResultStream()
                .map(AccessPage::line).toList();
    }

    /** One history line: this page's words, or what the admin API did (the console, the scripts). */
    private static Map<String, String> line(AdminEvent event) {
        String by = "an admin";
        String what = event.getOperationType().name().toLowerCase(Locale.ROOT) + " "
                + (event.getResourcePath() == null ? "" : event.getResourcePath().replaceAll("^users/[^/]*/?", ""));
        try {
            Object value = event.getRepresentation() == null ? null : JsonSerialization.readValue(event.getRepresentation(), Object.class);
            if (value instanceof Map<?, ?> map && map.get("access") != null) {
                what = String.valueOf(map.get("access"));
                by = String.valueOf(map.get("by"));
            } else if (value instanceof List<?> list) {
                String names = String.join(", ", list.stream().filter(Map.class::isInstance)
                        .map(r -> String.valueOf(((Map<?, ?>) r).get("name"))).toList());
                what = (event.getOperationType() == OperationType.DELETE ? "took " + names + " away" : "gave " + names);
            }
        } catch (java.io.IOException e) {
            LOG.debug("access page: an admin event's representation is not JSON", e);
        }
        return Map.of("when", WHEN.format(Instant.ofEpochMilli(event.getTime())), "by", by, "what", what.trim());
    }

    // ---- plumbing ------------------------------------------------------------------------

    private String csrf(UserSessionModel userSession) {
        String note = userSession.getNote(CSRF_NOTE);
        if (note == null) {
            byte[] bytes = new byte[32];
            RANDOM.nextBytes(bytes);
            note = HexFormat.of().formatHex(bytes);
            userSession.setNote(CSRF_NOTE, note);
        }
        return note;
    }

    private LoginFormsProvider form(RealmModel realm, UserModel user) {
        return session.getProvider(LoginFormsProvider.class)
                .setAttribute("pageUrl", self(realm))
                .setAttribute("signedInAs", String.valueOf(user.getEmail()))
                .setAttribute("signOutUrl", base(realm) + "/protocol/openid-connect/logout?client_id=" + LOGIN_CLIENT);
    }

    private static Response html(int status, LoginFormsProvider form) {
        return Response.fromResponse(form.setStatus(Response.Status.fromStatusCode(status)).createForm("team-access.ftl"))
                .header("Cache-Control", "no-store").build();
    }

    private String base(RealmModel realm) {
        return session.getContext().getUri(UrlType.FRONTEND).getBaseUri() + "realms/" + realm.getName();
    }

    private String self(RealmModel realm) {
        return base(realm) + "/" + AccessPageFactory.PROVIDER_ID;
    }

    private String origin(RealmModel realm) {
        URI uri = session.getContext().getUri(UrlType.FRONTEND).getBaseUri();
        return uri.getScheme() + "://" + uri.getAuthority();
    }

    /** The realm's sign-in, through team-access, back to this page. The code is never redeemed, so the verifier is not kept. */
    private URI signIn(RealmModel realm) {
        byte[] bytes = new byte[32];
        RANDOM.nextBytes(bytes);
        String challenge = java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
        return org.keycloak.common.util.KeycloakUriBuilder.fromUri(base(realm) + "/protocol/openid-connect/auth")
                .queryParam("client_id", LOGIN_CLIENT).queryParam("response_type", "code").queryParam("scope", "openid")
                .queryParam("redirect_uri", self(realm)).queryParam("code_challenge", challenge)
                .queryParam("code_challenge_method", "S256").build();
    }
}
