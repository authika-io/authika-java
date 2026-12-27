package io.authika;

import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.crypto.RSASSAVerifier;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.util.JSONObjectUtils;
import com.nimbusds.jwt.SignedJWT;

import java.io.IOException;
import java.net.URI;
import java.time.Instant;
import java.util.*;
import java.util.concurrent.atomic.AtomicBoolean;

/** A single synthetic login. Bind one instance to the server's pending transaction. */
public final class Login {
    public static final class Rejected extends Exception {
        private Rejected() { super("Login rejected"); }
    }

    public static final class Unavailable extends Exception {
        private Unavailable() { super("Issuer unavailable"); }
    }

    @FunctionalInterface
    interface UserInfo {
        String subject(URI endpoint, String bearer) throws Exception;
    }

    private final String issuer;
    private final String audience;
    private final String nonce;
    private final UserInfo userInfo;
    private final AtomicBoolean consumed = new AtomicBoolean();
    private final Keys keys;

    static final String ISSUERS = "http://127[.]0[.]0[.]1:8081/(east|west)";

    @FunctionalInterface
    private interface Keys {
        RSAKey find(String kid) throws IOException;
    }

    /** Pin a trusted key set for this login. */
    public Login(String issuer, String audience, String nonce, String trustedJwks) {
        this(issuer, audience, nonce, trustedJwks, Login::request);
    }

    /** Follow key rotation through a cache for the same issuer. */
    public Login(String issuer, String audience, String nonce, KeyCache cache) {
        this(issuer, audience, nonce, cache, Login::request);
    }

    Login(String issuer, String audience, String nonce, String trustedJwks, UserInfo userInfo) {
        this(issuer, audience, nonce, KeyCache.parse(trustedJwks)::get, userInfo);
    }

    Login(String issuer, String audience, String nonce, KeyCache cache, UserInfo userInfo) {
        this(issuer, audience, nonce, matching(cache, issuer)::find, userInfo);
    }

    private Login(String issuer, String audience, String nonce, Keys keys, UserInfo userInfo) {
        if (issuer == null || !issuer.matches(ISSUERS)
                || !(issuer.substring(issuer.lastIndexOf('/') + 1) + "-web").equals(audience)
                || nonce == null || nonce.isBlank() || nonce.length() > 256) {
            throw new IllegalArgumentException("Invalid demo transaction");
        }
        this.issuer = issuer;
        this.audience = audience;
        this.nonce = nonce;
        this.keys = keys;
        this.userInfo = userInfo;
    }

    private static KeyCache matching(KeyCache cache, String issuer) {
        if (!cache.issuer().equals(issuer)) throw new IllegalArgumentException("Invalid demo transaction");
        return cache;
    }

    /** Consume the transaction even on failure. Only an authenticated subject is returned. */
    public String verify(String idToken, String accessToken) throws Rejected, Unavailable {
        if (!consumed.compareAndSet(false, true)) throw new Rejected();
        String subject;
        try {
            if (idToken.length() > 8192 || !accessToken.matches("[a-zA-Z0-9_-]{1,256}")) throw new Rejected();
            var token = SignedJWT.parse(idToken);
            var header = token.getHeader();
            if (header.getKeyID() == null) throw new Rejected();
            var key = keys.find(header.getKeyID());
            if (key == null || !JWSAlgorithm.RS256.equals(header.getAlgorithm())
                    || !JOSEObjectType.JWT.equals(header.getType())
                    || !header.getIncludedParams().equals(Set.of("alg", "kid", "typ"))
                    || !token.verify(new RSASSAVerifier(key.toRSAPublicKey()))) throw new Rejected();
            var claims = token.getJWTClaimsSet();
            long now = Instant.now().getEpochSecond();
            long issued = claims.getIssueTime().toInstant().getEpochSecond();
            long expires = claims.getExpirationTime().toInstant().getEpochSecond();
            subject = claims.getSubject();
            if (!claims.getClaims().keySet().equals(Set.of("iss", "aud", "sub", "nonce", "iat", "exp"))
                    || !issuer.equals(claims.getIssuer()) || !List.of(audience).equals(claims.getAudience())
                    || !nonce.equals(claims.getStringClaim("nonce"))
                    || subject == null || subject.isBlank() || subject.length() > 256
                    || issued > now || expires <= now || issued < expires - 120) throw new Rejected();
        } catch (IOException outage) {
            // Only the key lookup performs I/O here.
            throw new Unavailable();
        } catch (Exception invalid) {
            throw new Rejected();
        }
        try {
            if (!subject.equals(userInfo.subject(URI.create(issuer + "/userinfo"), accessToken))) {
                throw new Rejected();
            }
            return subject;
        } catch (Rejected denied) {
            throw denied;
        } catch (Exception unavailable) {
            throw new Unavailable();
        }
    }

    private static String request(URI endpoint, String bearer) throws Exception {
        Http.Reply reply;
        try {
            reply = Http.send(endpoint, bearer, null, 4096);
        } catch (Http.TooLarge invalid) {
            throw new Rejected();
        }
        if (reply.status() == 401 || reply.status() == 403) throw new Rejected();
        if (reply.status() != 200) throw new IOException();
        var body = JSONObjectUtils.parse(reply.body());
        if (!body.keySet().equals(Set.of("sub"))) throw new Rejected();
        return JSONObjectUtils.getString(body, "sub");
    }
}
