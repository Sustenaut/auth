package eu.sustenaut.auth;

import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.Response;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.time.format.DateTimeParseException;
import java.util.Map;
import org.keycloak.models.RealmModel;

/**
 * The admin freeze (two-slot deploy, step 2): while auth is being updated, nothing changes
 * accounts, clients or permissions in it, and sign-in keeps working. The freeze sets the realm
 * attribute {@value #ATTRIBUTE} in every realm (dev/freeze.py, run by the convergence engine)
 * to the time it expects to end, ISO-8601 in UTC; the unfreeze removes it. The time is for
 * messages only: a realm stays frozen until the attribute is gone, however late, because a slot
 * kept as the fall-back after a switch must stay frozen.
 *
 * <p>The extension's own write paths ask {@link #until}: /app-registration's changes
 * ({@link #refusal}), the registration endpoint's client changes (FamilyClientRules), "Remove
 * my access" (LeaveDomainAction), the hourly tick (AppRegistrationResourceFactory: expiries,
 * DNS re-checks, FamilyRemoval's deletions), and the offers after sign-in that write
 * (FamilyPasskeyOffer, MemberCredentialAction). The admin API is closed outside Keycloak
 * (dev/freeze.py): NetworkPolicy keycloak's frozen form and the admin tunnel's Service.
 */
final class Freeze {

    static final String ATTRIBUTE = "sustenaut.frozen";
    private static final long DEFAULT_RETRY_SECONDS = 300;
    private static final DateTimeFormatter CLOCK = DateTimeFormatter.ofPattern("HH:mm 'UTC'").withZone(ZoneOffset.UTC);

    private Freeze() {}

    /** The expected end as set while the realm is frozen; null when it is not. */
    static String until(RealmModel realm) {
        String value = realm == null ? null : realm.getAttribute(ATTRIBUTE);
        return value == null || value.isBlank() ? null : value.trim();
    }

    static boolean frozen(RealmModel realm) {
        return until(realm) != null;
    }

    /** "13:45 UTC" for an ISO time; null when it can't be read. */
    static String clock(String until) {
        try {
            return CLOCK.format(Instant.parse(until));
        } catch (DateTimeParseException | NullPointerException e) {
            return null;
        }
    }

    /** The one sentence every refusal says. */
    static String message(String until) {
        String at = clock(until);
        return at == null
                ? "Sign-in is being updated: changes are paused for a few minutes. Please try again then."
                : "Sign-in is being updated: changes are paused until " + at + ". Please try again after that.";
    }

    /** Seconds until the expected end, at least a minute; five minutes when it can't be read. */
    static long retryAfter(String until, Instant now) {
        try {
            return Math.max(60, Instant.parse(until).getEpochSecond() - now.getEpochSecond());
        } catch (DateTimeParseException | NullPointerException e) {
            return DEFAULT_RETRY_SECONDS;
        }
    }

    /** 503 with Retry-After for a JSON caller while the realm is frozen; null when it is not. */
    static Response refusal(RealmModel realm) {
        String until = until(realm);
        if (until == null) {
            return null;
        }
        return Response.status(503)
                .header("Retry-After", Long.toString(retryAfter(until, Instant.now())))
                .entity(Map.of("error", "frozen", "error_description", message(until), "until", until))
                .type(MediaType.APPLICATION_JSON).build();
    }
}
