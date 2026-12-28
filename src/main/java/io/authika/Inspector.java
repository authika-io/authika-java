package io.authika;

import java.util.Map;
import java.util.regex.Pattern;

/**
 * Checks tokens of requests to an API. Obtain it from {@link Client#inspector}.
 *
 * <p>Results are never cached, so a revocation counts at once. It is safe for concurrent use.
 */
public final class Inspector {
    private static final Pattern BEARER = Pattern.compile("(?i:bearer) ([A-Za-z0-9_-]{1,256})");

    private final Endpoint endpoint;

    Inspector(Client client, String clientSecret) {
        if (!Endpoint.opaque(clientSecret)) throw new IllegalArgumentException("Invalid client options");
        endpoint = new Endpoint(client, clientSecret);
    }

    /**
     * Ask the issuer about a token.
     *
     * @throws Login.Unavailable also when the answer is unclear
     */
    public Inspection inspect(String token) throws Login.Unavailable {
        if (!Endpoint.opaque(token)) return Inspection.INACTIVE;
        try {
            var answer = Client.object(endpoint.post(KeyCache.Endpoints::introspection, Map.of("token", token)));
            var scope = answer.get("scope");
            var scopes = scope == null ? Inspection.INACTIVE.scopes() : Inspection.split(scope);
            if (Boolean.FALSE.equals(answer.get("active"))) return Inspection.INACTIVE;
            if (Boolean.TRUE.equals(answer.get("active")) && scopes != null
                    && answer.get("client_id") instanceof String client && Client.text(client)) {
                return new Inspection(true, client, scopes);
            }
        } catch (Login.Rejected refused) {
            // Refused credentials and unreadable answers say nothing about the token.
        }
        throw new Login.Unavailable();
    }

    /**
     * Check the Authorization header of a request and one required scope.
     *
     * @throws Login.Rejected when the token or the scope is missing
     */
    public Inspection authorize(String header, String scope) throws Login.Rejected, Login.Unavailable {
        var match = BEARER.matcher(header == null ? "" : header);
        if (!match.matches()) throw new Login.Rejected();
        var found = inspect(match.group(1));
        if (!found.active() || scope == null || !found.scopes().contains(scope)) throw new Login.Rejected();
        return found;
    }
}
