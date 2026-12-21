package eu.sustenaut.auth;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.lang.reflect.Proxy;
import java.time.Instant;
import org.junit.jupiter.api.Test;
import org.keycloak.models.RealmModel;

/** The admin freeze: a realm attribute, read by the extension's write paths. */
class FreezeTest {

    static RealmModel realm(String frozen) {
        return (RealmModel) Proxy.newProxyInstance(RealmModel.class.getClassLoader(), new Class<?>[] {RealmModel.class},
                (proxy, method, args) -> switch (method.getName()) {
                    case "getAttribute" -> Freeze.ATTRIBUTE.equals(args[0]) ? frozen : null;
                    case "hashCode" -> System.identityHashCode(proxy);
                    case "equals" -> proxy == args[0];
                    default -> null;
                });
    }

    @Test
    void aRealmWithoutTheAttributeIsNotFrozen() {
        assertFalse(Freeze.frozen(realm(null)));
        assertFalse(Freeze.frozen(realm("  ")));
        assertFalse(Freeze.frozen(null));
        assertNull(Freeze.refusal(realm(null))); // the 503 itself needs a JAX-RS runtime: prove_freeze.py
    }

    @Test
    void anyValueFreezesEvenAPastOrUnreadableEnd() {
        // A slot kept frozen as the fall-back stays frozen past the time it expected.
        assertTrue(Freeze.frozen(realm("2020-01-01T00:00:00Z")));
        assertTrue(Freeze.frozen(realm("soon")));
    }

    @Test
    void theMessageSaysUntilWhenInUtc() {
        assertEquals("Sign-in is being updated: changes are paused until 13:45 UTC. Please try again after that.",
                Freeze.message("2026-12-21T13:45:10Z"));
        assertEquals("Sign-in is being updated: changes are paused for a few minutes. Please try again then.",
                Freeze.message("soon"));
    }

    @Test
    void retryAfterCountsToTheEndAtLeastAMinute() {
        Instant now = Instant.parse("2026-12-21T13:00:00Z");
        assertEquals(900, Freeze.retryAfter("2026-12-21T13:15:00Z", now));
        assertEquals(60, Freeze.retryAfter("2026-12-21T12:00:00Z", now));
        assertEquals(300, Freeze.retryAfter("soon", now));
    }
}
