package io.authika;

import com.nimbusds.jose.crypto.RSASSAVerifier;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.util.Base64URL;
import com.nimbusds.jose.util.JSONObjectUtils;
import com.nimbusds.jwt.SignedJWT;
import java.io.IOException;
import java.net.URI;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.function.Function;
import java.util.function.LongSupplier;
import java.util.regex.Pattern;

/**
 * Checks sign-ins of one realm. Issuer and audience must come from trusted configuration.
 *
 * <p>Create one instance per realm, because it caches the public keys. Instances are safe for
 * concurrent use. Calls block for at most the timeout per request.
 */
public final class Client {
    private static final int MAX_ANSWER = 16384;
    private static final long MAX_LIFETIME = 300;
    private static final long CLOCK_SKEW = 60;
    private static final Duration TIMEOUT = Duration.ofSeconds(3);
    // HTTPS, or HTTP to a literal loopback address. No query, dot segment or trailing slash.
    private static final Pattern ISSUER = Pattern.compile(
        "(https://[a-z0-9]([a-z0-9.-]*[a-z0-9])?|http://(127\\.0\\.0\\.1|\\[::1\\]))(:[0-9]{1,5})?(/[A-Za-z0-9_-]+)*");
    private static final Map<String, String> DEMO = Map.of(
        "http://127.0.0.1:8081/east", "east-web", "http://127.0.0.1:8081/west", "west-web");

    @FunctionalInterface
    interface Transport {
        Http.Reply send(URI endpoint, String authorization, String form) throws IOException;
    }

    private final String issuer;
    private final String audience;
    private final Transport transport;
    private final Map<String, RSAKey> pinned;
    private final KeyCache cache;
    private final LongSupplier clock;

    /** Look up endpoints and keys at the issuer, with three seconds per request. */
    public Client(String issuer, String audience) {
        this(issuer, audience, TIMEOUT);
    }

    /** The timeout covers a whole request and is at most ten seconds. */
    public Client(String issuer, String audience, Duration timeout) {
        this(issuer, audience, null, null, transport(timeout), System::nanoTime);
    }

    /** Trust exactly the one to three keys of this JWKS instead of looking them up. */
    public Client(String issuer, String audience, Duration timeout, String trustedJwks) {
        this(issuer, audience, KeyCache.parse(trustedJwks), null, transport(timeout), System::nanoTime);
    }

    Client(String issuer, String audience, Map<String, RSAKey> pinned, KeyCache.Endpoints endpoints,
            Transport transport, LongSupplier clock) {
        if (issuer == null || issuer.length() > 512 || !ISSUER.matcher(issuer).matches()) {
            throw new IllegalArgumentException("Invalid issuer");
        }
        if (!text(audience)) throw new IllegalArgumentException("Invalid audience");
        this.issuer = issuer;
        this.audience = audience;
        this.pinned = pinned;
        this.transport = transport;
        this.clock = clock;
        cache = new KeyCache(issuer, endpoints, this::lookup, clock);
    }

    /** Accept only the two synthetic issuers, each with its own web client. */
    public static Client demo(String issuer, String audience) {
        return demo(issuer, audience, TIMEOUT);
    }

    /** Accept only the two synthetic issuers, each with its own web client. */
    public static Client demo(String issuer, String audience, Duration timeout) {
        return demo(issuer, audience, null, transport(timeout), System::nanoTime);
    }

    static Client demo(String issuer, String audience, Map<String, RSAKey> pinned, Transport transport,
            LongSupplier clock) {
        if (issuer == null || audience == null || !audience.equals(DEMO.get(issuer))) {
            throw new IllegalArgumentException("Invalid issuer");
        }
        var endpoints = new KeyCache.Endpoints(URI.create(issuer + "/keys"), URI.create(issuer + "/userinfo"),
            URI.create(issuer + "/authorize"), URI.create(issuer + "/token"), URI.create(issuer + "/revoke"), null, null);
        return new Client(issuer, audience, pinned, endpoints, transport, clock);
    }

    private static Transport transport(Duration timeout) {
        var limit = Http.timeout(timeout);
        return (endpoint, authorization, form) -> Http.send(endpoint, authorization, form, MAX_ANSWER, limit);
    }

    private String lookup(URI endpoint) throws IOException {
        var reply = transport.send(endpoint, null, null);
        if (reply.status() != 200) throw new IOException("Issuer unavailable");
        return reply.body();
    }

    /** Return a one-use login. Keep it with the pending browser transaction that holds the nonce. */
    public Login login(String nonce) {
        if (!text(nonce)) throw new IllegalArgumentException("Invalid nonce");
        return new Login(this, nonce);
    }

    /** Handle whole sign-ins of a public client. The redirect URI must equal the registered one. */
    public SignIn signIn(String redirectUri) {
        return signIn(redirectUri, null, "openid", new MemoryStore());
    }

    /** Like {@link #signIn(String)}. The client secret is null for a public client. */
    public SignIn signIn(String redirectUri, String clientSecret, String scope, TransactionStore store) {
        return new SignIn(this, redirectUri, clientSecret, scope, store);
    }

    /** Get access tokens for this machine client. The audience is its client ID. */
    public ServiceTokens serviceTokens(String clientSecret, String scope) {
        return new ServiceTokens(this, clientSecret, scope, clock);
    }

    /** Check access tokens of requests to this API. The audience is its client ID. */
    public Inspector inspector(String clientSecret) {
        return new Inspector(this, clientSecret);
    }

    /** Check that an access token still belongs to a live session. */
    public Identity userInfo(String accessToken) throws Login.Rejected, Login.Unavailable {
        if (accessToken == null || !accessToken.matches("[A-Za-z0-9_-]{1,256}")) throw new Login.Rejected();
        Http.Reply reply;
        try {
            reply = transport.send(cache.locate().userInfo(), "Bearer " + accessToken, null);
        } catch (IOException outage) {
            throw new Login.Unavailable();
        }
        if (reply.status() == 401 || reply.status() == 403) throw new Login.Rejected();
        if (reply.status() != 200) throw new Login.Unavailable();
        if (object(reply.body()).get("sub") instanceof String subject && text(subject)) {
            return new Identity(issuer, subject);
        }
        throw new Login.Rejected();
    }

    static Map<String, Object> object(String body) throws Login.Rejected {
        try {
            var answer = JSONObjectUtils.parse(body);
            if (answer != null) return answer;
        } catch (Exception invalid) {
            // Reported below.
        }
        throw new Login.Rejected();
    }

    String issuer() {
        return issuer;
    }

    String audience() {
        return audience;
    }

    URI endpoint(Function<KeyCache.Endpoints, URI> choice) throws Login.Unavailable {
        try {
            var found = choice.apply(cache.locate());
            if (found != null) return found;
        } catch (IOException outage) {
            // Reported below.
        }
        throw new Login.Unavailable();
    }

    /** Send a form once. HTTP 400 and 401 mean that the issuer refused it. */
    String post(URI endpoint, String authorization, String form) throws Login.Rejected, Login.Unavailable {
        Http.Reply reply;
        try {
            reply = transport.send(endpoint, authorization, form);
        } catch (IOException outage) {
            throw new Login.Unavailable();
        }
        if (reply.status() == 400 || reply.status() == 401) throw new Login.Rejected();
        if (reply.status() != 200) throw new Login.Unavailable();
        return reply.body();
    }

    /** Check everything except the session. */
    Identity check(String idToken, String nonce) throws Login.Rejected, Login.Unavailable {
        try {
            if (idToken.length() > 8192) throw new Login.Rejected();
            var token = SignedJWT.parse(idToken);
            for (var part : token.getParsedParts()) {
                // Accept only the canonical form.
                if (!part.equals(Base64URL.encode(part.decode()))) throw new Login.Rejected();
            }
            // Untrusted until the signature is checked. The key ID only selects a published key.
            var header = token.getHeader().toJSONObject();
            if (header.size() != 3 || !"RS256".equals(header.get("alg")) || !"JWT".equals(header.get("typ"))
                    || !(header.get("kid") instanceof String kid) || !text(kid)) throw new Login.Rejected();
            var key = pinned == null ? cache.find(kid) : pinned.get(kid);
            if (key == null || !token.verify(new RSASSAVerifier(key.toRSAPublicKey()))) throw new Login.Rejected();
            var claims = token.getPayload().toJSONObject();
            long now = Instant.now().getEpochSecond();
            long issued = (Long) claims.get("iat");
            long expires = (Long) claims.get("exp");
            long starts = claims.containsKey("nbf") ? (Long) claims.get("nbf") : 0;
            if (!issuer.equals(claims.get("iss")) || !nonce.equals(claims.get("nonce"))
                    || !(audience.equals(claims.get("aud")) || List.of(audience).equals(claims.get("aud")))
                    || !(claims.get("sub") instanceof String subject) || !text(subject)
                    || starts > now + CLOCK_SKEW || issued > now + CLOCK_SKEW || expires <= now || expires <= issued
                    || expires - MAX_LIFETIME > issued) throw new Login.Rejected();
            return new Identity(issuer, subject);
        } catch (IOException outage) {
            // Only the key lookup performs I/O here.
            throw new Login.Unavailable();
        } catch (Exception invalid) {
            throw new Login.Rejected();
        }
    }

    static boolean text(String value) {
        return value != null && !value.isEmpty() && value.length() <= 256;
    }

    @Override
    public String toString() {
        return "Client[issuer=" + issuer + ", audience=" + audience + "]";
    }
}
