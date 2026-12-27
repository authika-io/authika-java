package io.authika;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.*;
import java.io.IOException;
import java.net.URI;
import java.util.*;
import java.util.function.LongSupplier;

/**
 * Public signing keys of one realm, shared by all of its logins. Safe for use as a singleton.
 *
 * <p>Keys expire after 60 seconds. Lookups start at most every five seconds, including for
 * unknown key IDs, and concurrent callers share one request.
 */
public final class KeyCache {
    private static final long LIFETIME = 60_000_000_000L;
    private static final long COOLDOWN = 5_000_000_000L;

    @FunctionalInterface
    interface Source {
        String read(URI endpoint) throws Exception;
    }

    private final String issuer;
    private final Source source;
    private final LongSupplier clock;
    private Map<String, RSAKey> keys = Map.of();
    private Long fetched;
    private Long attempted;

    public KeyCache(String issuer) {
        this(issuer, KeyCache::request, System::nanoTime);
    }

    KeyCache(String issuer, Source source, LongSupplier clock) {
        if (issuer == null || !issuer.matches(Login.ISSUERS)) throw new IllegalArgumentException("Invalid issuer");
        this.issuer = issuer;
        this.source = source;
        this.clock = clock;
    }

    String issuer() {
        return issuer;
    }

    /** Return the key, or null when the issuer does not publish it. */
    synchronized RSAKey find(String kid) throws IOException {
        // The lock is held during the bounded request so that callers wait for its result.
        long now = clock.getAsLong();
        boolean fresh = fetched != null && now - fetched < LIFETIME;
        if (fresh && keys.containsKey(kid)) return keys.get(kid);
        if (attempted != null && now - attempted < COOLDOWN) {
            if (fresh) return null;
            throw new IOException("Issuer unavailable");
        }
        attempted = now;
        String answer;
        try {
            answer = source.read(URI.create(issuer + "/keys"));
        } catch (Exception outage) {
            // Unexpired keys stay usable.
            throw new IOException("Issuer unavailable");
        }
        // Any answer replaces the keys, so an empty or invalid set takes effect at once.
        fetched = now;
        try {
            keys = parse(answer);
        } catch (IllegalArgumentException invalid) {
            keys = Map.of();
        }
        return keys.get(kid);
    }

    /** Accept one key, or two during rollover, and reject the whole set otherwise. */
    static Map<String, RSAKey> parse(String jwks) {
        try {
            if (jwks.length() > 16384) throw new IllegalArgumentException();
            var candidates = JWKSet.parse(jwks).getKeys();
            if (candidates.isEmpty() || candidates.size() > 2) throw new IllegalArgumentException();
            var result = new HashMap<String, RSAKey>();
            for (var candidate : candidates) {
                if (!(candidate instanceof RSAKey key) || key.isPrivate()
                        || key.size() < 2048 || key.size() > 4096
                        || key.getKeyID() == null || key.getKeyID().isBlank()
                        || (key.getAlgorithm() != null && !JWSAlgorithm.RS256.equals(key.getAlgorithm()))
                        || (key.getKeyUse() != null && !KeyUse.SIGNATURE.equals(key.getKeyUse()))
                        || (key.getKeyOperations() != null && !Set.of(KeyOperation.VERIFY).equals(key.getKeyOperations()))
                        || result.putIfAbsent(key.getKeyID(), key) != null) {
                    throw new IllegalArgumentException();
                }
            }
            return Map.copyOf(result);
        } catch (Exception invalid) {
            throw new IllegalArgumentException("Invalid trusted key set");
        }
    }

    private static String request(URI endpoint) throws IOException {
        var reply = Http.send(endpoint, null, null, 16384);
        if (reply.status() != 200) throw new IOException();
        return reply.body();
    }
}
