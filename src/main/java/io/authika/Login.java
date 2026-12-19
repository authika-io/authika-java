package io.authika;

import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.crypto.RSASSAVerifier;
import com.nimbusds.jose.jwk.*;
import com.nimbusds.jose.util.JSONObjectUtils;
import com.nimbusds.jwt.SignedJWT;

import java.io.IOException;
import java.net.HttpURLConnection;
import java.net.Proxy;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.*;
import java.util.concurrent.atomic.AtomicBoolean;

/** A single synthetic login. Bind one instance to the server's pending transaction. */
public final class Login {
    public static final class Rejected extends Exception {
        private Rejected() { super("Login rejected"); }
    }

    public static final class Unavailable extends Exception {
        private Unavailable() { super("UserInfo unavailable"); }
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
    private final Map<String, RSAKey> keys = new HashMap<>();

    public Login(String issuer, String audience, String nonce, String trustedJwks) {
        this(issuer, audience, nonce, trustedJwks, Login::request);
    }

    Login(String issuer, String audience, String nonce, String trustedJwks, UserInfo userInfo) {
        if (issuer == null || !issuer.matches("http://127[.]0[.]0[.]1:8081/(east|west)")
                || !(issuer.substring(issuer.lastIndexOf('/') + 1) + "-web").equals(audience)
                || nonce == null || nonce.isBlank() || nonce.length() > 256) {
            throw new IllegalArgumentException("Invalid demo transaction");
        }
        try {
            if (trustedJwks.length() > 16384) throw new IllegalArgumentException();
            var candidates = JWKSet.parse(trustedJwks).getKeys();
            if (candidates.isEmpty() || candidates.size() > 2) throw new IllegalArgumentException();
            for (var candidate : candidates) {
                if (!(candidate instanceof RSAKey key) || key.isPrivate()
                        || key.size() < 2048 || key.size() > 4096
                        || key.getKeyID() == null || key.getKeyID().isBlank()
                        || (key.getAlgorithm() != null && !JWSAlgorithm.RS256.equals(key.getAlgorithm()))
                        || (key.getKeyUse() != null && !KeyUse.SIGNATURE.equals(key.getKeyUse()))
                        || (key.getKeyOperations() != null && !Set.of(KeyOperation.VERIFY).equals(key.getKeyOperations()))
                        || keys.putIfAbsent(key.getKeyID(), key) != null) {
                    throw new IllegalArgumentException();
                }
            }
        } catch (Exception invalid) {
            throw new IllegalArgumentException("Invalid trusted key set");
        }
        this.issuer = issuer;
        this.audience = audience;
        this.nonce = nonce;
        this.userInfo = userInfo;
    }

    /** Consume the transaction even on failure. Only an authenticated subject is returned. */
    public String verify(String idToken, String accessToken) throws Rejected, Unavailable {
        if (!consumed.compareAndSet(false, true)) throw new Rejected();
        String subject;
        try {
            if (idToken.length() > 8192 || !accessToken.matches("[a-zA-Z0-9_-]{1,256}")) throw new Rejected();
            var token = SignedJWT.parse(idToken);
            var header = token.getHeader();
            var key = keys.get(header.getKeyID());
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
        var connection = (HttpURLConnection) endpoint.toURL().openConnection(Proxy.NO_PROXY);
        try {
            connection.setInstanceFollowRedirects(false);
            connection.setUseCaches(false);
            connection.setConnectTimeout(3000);
            connection.setReadTimeout(3000);
            connection.setRequestProperty("Authorization", "Bearer " + bearer);
            int status = connection.getResponseCode();
            if (status == 401 || status == 403) throw new Rejected();
            if (status != 200) throw new IOException();
            try (var stream = connection.getInputStream()) {
                var bytes = stream.readNBytes(4097);
                if (bytes.length > 4096) throw new Rejected();
                var body = JSONObjectUtils.parse(new String(bytes, StandardCharsets.UTF_8));
                if (!body.keySet().equals(Set.of("sub"))) throw new Rejected();
                return JSONObjectUtils.getString(body, "sub");
            }
        } finally {
            connection.disconnect();
        }
    }
}
