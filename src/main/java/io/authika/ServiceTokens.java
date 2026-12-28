package io.authika;

import java.util.Map;
import java.util.Set;
import java.util.concurrent.locks.ReentrantLock;
import java.util.function.LongSupplier;

/**
 * Access tokens of a machine client. Obtain it from {@link Client#serviceTokens}.
 *
 * <p>Create it once and share it. It is safe for concurrent use.
 */
public final class ServiceTokens {
    private static final long SECOND = 1_000_000_000L;
    private static final long COOLDOWN = 5 * SECOND;
    private static final long MARGIN = 30 * SECOND;
    private static final long LONGEST = 86400;

    private record Token(String value, long received, long life) {
        long age(long now) {
            return now - received;
        }
    }

    private final Endpoint endpoint;
    private final String scope;
    private final Set<String> requested;
    private final LongSupplier clock;
    // Held during a request, so that simultaneous callers wait for its result.
    private final ReentrantLock turn = new ReentrantLock();
    private Token token;
    private Long failed;
    private boolean refused;

    ServiceTokens(Client client, String clientSecret, String scope, LongSupplier clock) {
        requested = Inspection.split(scope);
        if (requested == null || !Endpoint.opaque(clientSecret)) {
            throw new IllegalArgumentException("Invalid client options");
        }
        endpoint = new Endpoint(client, clientSecret);
        this.scope = scope;
        this.clock = clock;
    }

    /**
     * Return a live access token. Simultaneous callers share one request.
     *
     * @throws Login.Rejected when the issuer refuses the client or scope
     */
    public String get() throws Login.Rejected, Login.Unavailable {
        turn.lock();
        try {
            long now = clock.getAsLong();
            if (token != null && token.age(now) < token.life() - Math.min(MARGIN, token.life() / 2)) {
                return token.value();
            }
            if (failed == null || now - failed >= COOLDOWN) {
                try {
                    token = request(now);
                    failed = null;
                    return token.value();
                } catch (Login.Rejected denied) {
                    token = null;
                    refused = true;
                } catch (Login.Unavailable outage) {
                    refused = false;
                }
                failed = now;
            }
            // An outage leaves an unexpired token usable.
            if (token != null && token.age(clock.getAsLong()) < token.life()) return token.value();
            if (refused) throw new Login.Rejected();
            throw new Login.Unavailable();
        } finally {
            turn.unlock();
        }
    }

    private Token request(long now) throws Login.Rejected, Login.Unavailable {
        var answer = Client.object(endpoint.post(KeyCache.Endpoints::token,
            Map.of("grant_type", "client_credentials", "scope", scope)));
        var granted = answer.get("scope") == null ? requested : Inspection.split(answer.get("scope"));
        if (answer.get("token_type") instanceof String type && type.equalsIgnoreCase("bearer")
                && answer.get("access_token") instanceof String value && Endpoint.opaque(value)
                && answer.get("expires_in") instanceof Long life && life > 0
                && granted != null && granted.containsAll(requested)) {
            return new Token(value, now, Math.min(life, LONGEST) * SECOND);
        }
        throw new Login.Rejected();
    }
}
