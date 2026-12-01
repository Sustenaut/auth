package eu.sustenaut.auth;

import java.util.List;
import org.keycloak.models.ClientModel;
import org.keycloak.models.ClientSessionContext;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.ProtocolMapperModel;
import org.keycloak.models.UserSessionModel;
import org.keycloak.protocol.oidc.mappers.AbstractOIDCProtocolMapper;
import org.keycloak.protocol.oidc.mappers.OIDCAccessTokenMapper;
import org.keycloak.protocol.oidc.mappers.OIDCIDTokenMapper;
import org.keycloak.protocol.oidc.mappers.UserInfoTokenMapper;
import org.keycloak.provider.ProviderConfigProperty;
import org.keycloak.representations.IDToken;

/**
 * The claim "access" in a domain's tokens (TeamAccess): the person's roles on THAT client only. A
 * controller gets all of the client's roles and the word "controller". An empty list for someone
 * with none. A client of the realm's own (realm/team.json's storage-cli) gets the roles of the
 * domain named in its mapper's {@value #FROM} whose names start with {@value #PREFIX}, and no
 * other word; a domain's client never does, whatever its mapper says. Works with oauth2-proxy's --oidc-groups-claim=access --allowed-group=&lt;role&gt;, which
 * passes them on in X-Forwarded-Groups. Worked out afresh at each token, so a change shows at the
 * person's next sign-in or token refresh.
 */
public class AccessClaimMapper extends AbstractOIDCProtocolMapper
        implements OIDCAccessTokenMapper, OIDCIDTokenMapper, UserInfoTokenMapper {

    public static final String PROVIDER_ID = "sustenaut-access";
    static final String CLAIM = "access";
    /** A mapper's setting: the domain whose roles to give; and what their names start with. */
    static final String FROM = "access.domain";
    static final String PREFIX = "access.prefix";

    @Override
    protected void setClaim(IDToken token, ProtocolMapperModel mapping, UserSessionModel userSession,
            KeycloakSession session, ClientSessionContext context) {
        ClientModel client = context.getClientSession().getClient();
        String domain = mapping.getConfig().get(FROM);
        if (domain == null || client.getAttribute(AppRegistration.DOMAIN) != null) {
            token.getOtherClaims().put(CLAIM, TeamAccess.claimOf(client, userSession.getUser()));
            return;
        }
        ClientModel holder = TeamAccess.clientOf(session, client.getRealm(), domain);
        token.getOtherClaims().put(CLAIM, holder == null ? List.of()
                : TeamAccess.only(TeamAccess.claimOf(holder, userSession.getUser()), mapping.getConfig().get(PREFIX)));
    }

    @Override
    public String getId() {
        return PROVIDER_ID;
    }

    @Override
    public String getDisplayType() {
        return "Sustenaut access claim";
    }

    @Override
    public String getDisplayCategory() {
        return TOKEN_MAPPER_CATEGORY;
    }

    @Override
    public String getHelpText() {
        return "The person's roles on this client in the claim access (a controller: all of them, and controller).";
    }

    @Override
    public List<ProviderConfigProperty> getConfigProperties() {
        return List.of();
    }
}
