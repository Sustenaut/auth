package eu.sustenaut.auth;

import java.util.List;
import org.jboss.logging.Logger;
import org.keycloak.Config;
import org.keycloak.models.GroupModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;
import org.keycloak.models.utils.KeycloakModelUtils;
import org.keycloak.models.utils.PostMigrationEvent;
import org.keycloak.services.resource.RealmResourceProvider;
import org.keycloak.services.resource.RealmResourceProviderFactory;

/**
 * Serves /realms/&lt;realm&gt;/access (AccessPage), and on each start, once the database is
 * ready, moves direct grants into permission sets in every realm with team access
 * (PermissionSets.move: idempotent, so a start with nothing to move changes nothing).
 */
public class AccessPageFactory implements RealmResourceProviderFactory {

    public static final String PROVIDER_ID = "access";
    private static final Logger LOG = Logger.getLogger(AccessPageFactory.class);

    @Override
    public RealmResourceProvider create(KeycloakSession session) {
        return new AccessPage(session);
    }

    @Override
    public String getId() {
        return PROVIDER_ID;
    }

    @Override
    public void init(Config.Scope config) {}

    @Override
    public void postInit(KeycloakSessionFactory factory) {
        factory.register(event -> {
            if (event instanceof PostMigrationEvent) {
                KeycloakModelUtils.runJobInTransaction(factory, AccessPageFactory::moveAll);
            }
        });
    }

    /**
     * Each realm's move in a transaction of its own: one that fails is logged and rolled back,
     * and Keycloak starts all the same (the page then shows what is left as warnings).
     */
    static void moveAll(KeycloakSession session) {
        KeycloakSessionFactory factory = session.getKeycloakSessionFactory();
        List<String> realms = session.realms().getRealmsStream().filter(TeamAccess::enabled).map(RealmModel::getId).toList();
        for (String id : realms) {
            try {
                KeycloakModelUtils.runJobInTransaction(factory, inner -> moveOne(inner, inner.realms().getRealm(id)));
            } catch (RuntimeException e) {
                LOG.errorf(e, "permission sets: the move failed in realm %s; nothing of it was kept", id);
            }
        }
    }

    static void moveOne(KeycloakSession session, RealmModel realm) {
        session.getContext().setRealm(realm);
        int changes = PermissionSets.move(session, realm, LOG::info, new PermissionSets.Mover() {
            @Override
            public void set(GroupModel set, String what) {
                AccessPage.history(session, realm, null, "groups/" + set.getId(), what);
            }

            @Override
            public void person(UserModel user, String what) {
                AccessPage.history(session, realm, null, "users/" + user.getId(), what);
            }
        });
        LOG.infof("permission sets: %s: %d changes on start", realm.getName(), changes);
    }

    @Override
    public void close() {}
}
