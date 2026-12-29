package io.authika;

import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.util.Base64URL;
import com.nimbusds.jose.util.JSONObjectUtils;
import java.io.IOException;
import java.net.URI;
import java.util.*;
import java.util.function.LongSupplier;

/**
 * Endpoints and public signing keys of one realm.
 *
 * <p>Keys expire after 60 seconds. Lookups start at most every five seconds, including for
 * unknown key IDs, and concurrent callers share one request.
 */
final class KeyCache {
    private static final long LIFETIME = 60_000_000_000L;
    private static final long COOLDOWN = 5_000_000_000L;
    private static final int MAX_KEYS = 3;
    private static final Set<String> PRIVATE = Set.of("d", "p", "q", "dp", "dq", "qi", "oth");

    /** The endpoints for whole sign-ins are null when the issuer names none below itself. */
    record Endpoints(URI keys, URI userInfo, URI authorization, URI token, URI revocation, URI endSession,
            URI introspection) {}

    /** Returns the body of a 200 answer, or null when it is too large. Everything else throws. */
    @FunctionalInterface
    interface Source {
        String read(URI endpoint) throws IOException;
    }

    private final String issuer;
    private final Source source;
    private final LongSupplier clock;
    private volatile Endpoints endpoints;
    private Long probed;
    private Map<String, RSAKey> keys = Map.of();
    private Long fetched;
    private Long attempted;

    /** Without endpoints they come from the discovery document of the issuer. */
    KeyCache(String issuer, Endpoints endpoints, Source source, LongSupplier clock) {
        this.issuer = issuer;
        this.endpoints = endpoints;
        this.source = source;
        this.clock = clock;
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
        // An outage throws here and leaves unexpired keys usable.
        var answer = source.read(locate().keys());
        // Any answer replaces the keys, so an empty or invalid set takes effect at once.
        fetched = now;
        try {
            keys = parse(answer);
        } catch (IllegalArgumentException invalid) {
            keys = Map.of();
        }
        return keys.get(kid);
    }

    /** Ask a configured issuer once and accept only endpoints below it. */
    Endpoints locate() throws IOException {
        var known = endpoints;
        return known != null ? known : discover();
    }

    private synchronized Endpoints discover() throws IOException {
        if (endpoints != null) return endpoints;
        long now = clock.getAsLong();
        if (probed != null && now - probed < COOLDOWN) throw new IOException("Issuer unavailable");
        probed = now;
        var answer = source.read(URI.create(issuer + "/.well-known/openid-configuration"));
        try {
            var document = JSONObjectUtils.parse(answer);
            if (issuer.equals(document.get("issuer"))) {
                endpoints = new Endpoints(required(document.get("jwks_uri")),
                    required(document.get("userinfo_endpoint")), below(document.get("authorization_endpoint")),
                    below(document.get("token_endpoint")), below(document.get("revocation_endpoint")),
                    below(document.get("end_session_endpoint")),
                    below(document.get("introspection_endpoint")));
                return endpoints;
            }
        } catch (Exception invalid) {
            // Reported below.
        }
        throw new IOException("Issuer unavailable");
    }

    private URI below(Object url) {
        if (!(url instanceof String text) || !text.startsWith(issuer)
                || !text.substring(issuer.length()).matches("(/[A-Za-z0-9_-]+)+")) {
            return null;
        }
        return URI.create(text);
    }

    private URI required(Object url) {
        var found = below(url);
        if (found == null) throw new IllegalArgumentException();
        return found;
    }

    /** Accept up to three keys, as published during a rotation, and reject the whole set otherwise. */
    static Map<String, RSAKey> parse(String jwks) {
        try {
            if (jwks.length() > 16384) throw new IllegalArgumentException();
            var candidates = (List<?>) JSONObjectUtils.parse(jwks).get("keys");
            if (candidates.isEmpty() || candidates.size() > MAX_KEYS) throw new IllegalArgumentException();
            var result = new HashMap<String, RSAKey>();
            for (var candidate : candidates) {
                var key = (Map<?, ?>) candidate;
                var kid = (String) key.get("kid");
                var modulus = (String) key.get("n");
                if (!"RSA".equals(key.get("kty")) || !"AQAB".equals(key.get("e"))
                        || kid.isEmpty() || kid.length() > 256
                        || (key.containsKey("alg") && !"RS256".equals(key.get("alg")))
                        || (key.containsKey("use") && !"sig".equals(key.get("use")))
                        || (key.containsKey("key_ops") && !((List<?>) key.get("key_ops")).contains("verify"))
                        || !Collections.disjoint(key.keySet(), PRIVATE)
                        || !modulus.matches("[A-Za-z0-9_-]{342,683}")) {
                    throw new IllegalArgumentException();
                }
                var number = new Base64URL(modulus);
                int bits = number.decodeToBigInteger().bitLength();
                var parsed = new RSAKey.Builder(number, new Base64URL("AQAB")).keyID(kid).build();
                if (bits < 2048 || bits > 4096 || result.putIfAbsent(kid, parsed) != null) {
                    throw new IllegalArgumentException();
                }
            }
            return Map.copyOf(result);
        } catch (Exception invalid) {
            throw new IllegalArgumentException("Invalid trusted key set");
        }
    }
}
