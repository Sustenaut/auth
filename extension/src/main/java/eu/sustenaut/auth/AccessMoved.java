package eu.sustenaut.auth;

import jakarta.ws.rs.GET;
import jakarta.ws.rs.Path;
import jakarta.ws.rs.core.Response;
import java.net.URI;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.services.resource.RealmResourceProvider;

/**
 * /realms/&lt;realm&gt;/access, where the access page used to be: in a realm with team access it
 * sends the browser on to the convergence engine's /access, the address in
 * {@value #PAGE} (k8s/keycloak.yaml), so bookmarks keep working. Elsewhere, or with no address
 * set, there is nothing here (404).
 */
public class AccessMoved implements RealmResourceProvider {

    /** The environment variable with the access page's address now. */
    static final String PAGE = "SUSTENAUT_ACCESS_PAGE_URL";

    private final KeycloakSession session;

    AccessMoved(KeycloakSession session) {
        this.session = session;
    }

    @Override
    public Object getResource() {
        return this;
    }

    @Override
    public void close() {}

    @GET
    public Response page() {
        URI to = target(session.getContext().getRealm(), System.getenv(PAGE));
        return to == null ? Response.status(Response.Status.NOT_FOUND).build() : Response.seeOther(to).build();
    }

    @GET
    @Path("{tab: .*}")
    public Response tab() {
        return page();
    }

    /** Where a request for the old page goes (a 303 there), or null: nothing here (404). */
    static URI target(RealmModel realm, String to) {
        if (realm == null || !TeamAccess.enabled(realm) || to == null) {
            return null;
        }
        String address = to.strip();
        return address.startsWith("https://") || address.startsWith("http://") ? URI.create(address) : null;
    }
}
