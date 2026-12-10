package eu.sustenaut.auth;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

import java.lang.reflect.Proxy;
import org.junit.jupiter.api.Test;
import org.keycloak.models.RealmModel;

/** The old access page's address sends the browser on to the engine's /access. */
class AccessMovedTest {

    static RealmModel realm(boolean team) {
        return (RealmModel) Proxy.newProxyInstance(RealmModel.class.getClassLoader(), new Class<?>[] {RealmModel.class},
                (proxy, method, args) -> switch (method.getName()) {
                    case "getAttribute" -> team && TeamAccess.ENABLED.equals(args[0]) ? "true" : null;
                    case "hashCode" -> System.identityHashCode(proxy);
                    case "equals" -> proxy == args[0];
                    default -> null;
                });
    }

    @Test
    void aTeamRealmSendsTheBrowserOn() {
        assertEquals("https://convergence.example/access",
                AccessMoved.target(realm(true), " https://convergence.example/access\n").toString());
    }

    @Test
    void elsewhereOrWithNoAddressThereIsNothing() {
        assertNull(AccessMoved.target(realm(false), "https://convergence.example/access"));
        assertNull(AccessMoved.target(realm(true), null));
        assertNull(AccessMoved.target(realm(true), "javascript:alert(1)"));
        assertNull(AccessMoved.target(null, "https://convergence.example/access"));
    }
}
