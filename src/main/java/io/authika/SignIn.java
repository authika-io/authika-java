package io.authika;

import java.net.URI;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.Duration;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Handles whole sign-ins of one application. Obtain it from {@link Client#signIn(String)}.
 *
 * <p>Create it once and share it. It is safe for concurrent use.
 */
public final class SignIn {
    private static final Duration LIFETIME = Duration.ofMinutes(10);
    private static final SecureRandom RANDOM = new SecureRandom();

    /**
     * Redirect the browser to the URL and keep the handle in an HttpOnly, SameSite=Lax cookie or in
     * the server-side session.
     */
    public record Start(String url, String handle) {
        @Override
        public String toString() {
            return "Start[]";
        }
    }

    /** Tokens of one answer. */
    record Tokens(String access, String refresh, String id) {}

    private final Client client;
    private final String redirectUri;
    private final Endpoint endpoint;
    private final String scope;
    private final TransactionStore store;

    SignIn(Client client, String redirectUri, String clientSecret, String scope, TransactionStore store) {
        this.client = client;
        this.redirectUri = redirect(redirectUri);
        if (scope == null || scope.length() > 256 || !scope.matches("openid( [a-z_]+)*") || store == null
                || (clientSecret != null && !Endpoint.opaque(clientSecret))) {
            throw new IllegalArgumentException("Invalid sign-in options");
        }
        endpoint = new Endpoint(client, clientSecret);
        this.scope = scope;
        this.store = store;
    }

    /** Create a sign-in for one browser. */
    public Start start() throws Login.Unavailable {
        var address = client.endpoint(KeyCache.Endpoints::authorization);
        var handle = random();
        var pending = new TransactionStore.Pending(random(), random(), random());
        store.put(handle, pending, LIFETIME);
        var query = new LinkedHashMap<String, String>();
        query.put("client_id", client.audience());
        query.put("redirect_uri", redirectUri);
        query.put("response_type", "code");
        query.put("scope", scope);
        query.put("state", pending.state());
        query.put("nonce", pending.nonce());
        query.put("code_challenge_method", "S256");
        query.put("code_challenge", challenge(pending.verifier()));
        return new Start(address + "?" + Endpoint.encode(query), handle);
    }

    /**
     * Finish with the handle of this browser and the raw query of the callback, such as
     * {@code HttpServletRequest.getQueryString()}. It uses up the sign-in even when it fails.
     */
    public Session finish(String handle, String query) throws Login.Rejected, Login.Unavailable {
        // Consumed before anything else, so that a failed callback cannot be repeated.
        var pending = Endpoint.opaque(handle) ? store.take(handle) : null;
        if (pending == null) throw new Login.Rejected();
        var fields = parse(query);
        var state = required(fields, "state").getBytes(StandardCharsets.UTF_8);
        if (!MessageDigest.isEqual(state, pending.state().getBytes(StandardCharsets.UTF_8))
                || !required(fields, "iss").equals(client.issuer()) || fields.containsKey("error")) {
            throw new Login.Rejected();
        }
        var form = new LinkedHashMap<String, String>();
        form.put("grant_type", "authorization_code");
        form.put("code", required(fields, "code"));
        form.put("code_verifier", pending.verifier());
        form.put("redirect_uri", redirectUri);
        var tokens = exchange(form);
        if (tokens.id() == null) throw new Login.Rejected();
        var identity = client.login(pending.nonce()).verify(tokens.id(), tokens.access());
        return new Session(this, identity, tokens);
    }

    /** Continue with data from {@link Session#save}. Only one holder may refresh at a time. */
    public Session resume(Session.Saved saved) throws Login.Rejected {
        if (saved == null || !client.issuer().equals(saved.issuer()) || !client.audience().equals(saved.audience())
                || saved.subject() == null || saved.subject().isEmpty() || saved.idToken() == null
                || !Endpoint.opaque(saved.accessToken()) || !Endpoint.opaque(saved.refreshToken())) {
            throw new Login.Rejected();
        }
        return new Session(this, new Identity(saved.issuer(), saved.subject()),
            new Tokens(saved.accessToken(), saved.refreshToken(), saved.idToken()));
    }

    String audience() {
        return client.audience();
    }

    Tokens refresh(String token) throws Login.Rejected, Login.Unavailable {
        var form = new LinkedHashMap<String, String>();
        form.put("grant_type", "refresh_token");
        form.put("refresh_token", token);
        var tokens = exchange(form);
        if (tokens.refresh().equals(token)) throw new Login.Rejected();
        return tokens;
    }

    void revoke(String token) throws Login.Rejected, Login.Unavailable {
        endpoint.post(KeyCache.Endpoints::revocation, Map.of("token", token));
    }

    String signOutUrl(String idToken, String returnTo) throws Login.Unavailable {
        var query = new LinkedHashMap<String, String>();
        query.put("id_token_hint", idToken);
        if (returnTo != null) query.put("post_logout_redirect_uri", redirect(returnTo));
        return client.endpoint(KeyCache.Endpoints::endSession) + "?" + Endpoint.encode(query);
    }

    private Tokens exchange(Map<String, String> form) throws Login.Rejected, Login.Unavailable {
        var answer = Client.object(endpoint.post(KeyCache.Endpoints::token, form));
        if (answer.get("token_type") instanceof String type && type.equalsIgnoreCase("bearer")
                && answer.get("access_token") instanceof String access && Endpoint.opaque(access)
                && answer.get("refresh_token") instanceof String refresh && Endpoint.opaque(refresh)) {
            return new Tokens(access, refresh, answer.get("id_token") instanceof String id ? id : null);
        }
        throw new Login.Rejected();
    }

    private static String random() {
        var bytes = new byte[32];
        RANDOM.nextBytes(bytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    private static String challenge(String verifier) {
        try {
            var digest = MessageDigest.getInstance("SHA-256").digest(verifier.getBytes(StandardCharsets.US_ASCII));
            return Base64.getUrlEncoder().withoutPadding().encodeToString(digest);
        } catch (NoSuchAlgorithmException impossible) {
            throw new IllegalStateException("SHA-256 is required");
        }
    }

    /** HTTPS, or HTTP to a literal loopback address. */
    private static String redirect(String value) {
        try {
            if (value != null && value.length() <= 2048) {
                var uri = URI.create(value);
                boolean loopback = "http".equals(uri.getScheme())
                    && ("127.0.0.1".equals(uri.getHost()) || "[::1]".equals(uri.getHost()));
                if (uri.getHost() != null && uri.getRawUserInfo() == null && uri.getRawFragment() == null
                        && ("https".equals(uri.getScheme()) || loopback)) {
                    return value;
                }
            }
        } catch (IllegalArgumentException invalid) {
            // Reported below.
        }
        throw new IllegalArgumentException("Invalid redirect URI");
    }

    /** A repeated parameter becomes empty, which makes a required one invalid. */
    private static Map<String, String> parse(String query) throws Login.Rejected {
        var fields = new LinkedHashMap<String, String>();
        if (query == null || query.length() > 8192) throw new Login.Rejected();
        try {
            for (var pair : query.split("&")) {
                var parts = pair.split("=", 2);
                var name = URLDecoder.decode(parts[0], StandardCharsets.UTF_8);
                var value = parts.length == 2 ? URLDecoder.decode(parts[1], StandardCharsets.UTF_8) : "";
                fields.merge(name, value, (first, second) -> "");
            }
        } catch (IllegalArgumentException invalid) {
            throw new Login.Rejected();
        }
        return fields;
    }

    private static String required(Map<String, String> fields, String name) throws Login.Rejected {
        var value = fields.getOrDefault(name, "");
        if (value.isEmpty() || value.length() > 2048) throw new Login.Rejected();
        return value;
    }
}
