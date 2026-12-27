package io.authika;

import com.nimbusds.jose.*;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.*;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jwt.*;
import java.net.SocketTimeoutException;
import java.time.Instant;
import java.util.*;
import java.util.concurrent.*;

public final class ContractChecks {
    private static final String ISS = "http://127.0.0.1:8081/east";
    private static final String AUD = "east-web";
    private static final String NONCE = "fixture-nonce";
    private static final Login.UserInfo OK = (uri, bearer) -> {
        if (!uri.toString().equals(ISS + "/userinfo") || !bearer.equals("access")) throw new AssertionError();
        return "east-alice";
    };

    static Login login(String jwks) {
        return new Login(ISS, AUD, NONCE, jwks, OK);
    }

    static String token(RSAKey key, String issuer, String audience, String nonce, int offset) throws Exception {
        var now = Instant.now().plusSeconds(offset);
        var claims = new JWTClaimsSet.Builder().issuer(issuer).audience(audience).subject("east-alice")
            .claim("nonce", nonce).issueTime(Date.from(now)).expirationTime(Date.from(now.plusSeconds(120))).build();
        var header = new JWSHeader.Builder(JWSAlgorithm.RS256).type(JOSEObjectType.JWT).keyID(key.getKeyID()).build();
        var jwt = new SignedJWT(header, claims);
        jwt.sign(new RSASSASigner(key));
        return jwt.serialize();
    }

    static void denied(Login login, String token) throws Exception {
        try {
            login.verify(token, "access");
            throw new AssertionError("Unexpected acceptance");
        } catch (Login.Rejected expected) {
            if (!"Login rejected".equals(expected.getMessage()) || expected.getCause() != null) throw new AssertionError();
        }
    }

    public static void main(String[] args) throws Exception {
        var old = new RSAKeyGenerator(2048).keyID("old").generate();
        var current = new RSAKeyGenerator(2048).keyID("current").generate();
        String both = new JWKSet(List.of(old.toPublicJWK(), current.toPublicJWK())).toString();
        String keys = new JWKSet(current.toPublicJWK()).toString();
        String id = token(current, ISS, AUD, NONCE, 0);
        String previous = token(old, ISS, AUD, NONCE, 0);
        login(both).verify(previous, "access");
        login(both).verify(id, "access");
        denied(login(keys), previous);
        denied(login(keys), token(current, ISS, "west-web", NONCE, 0));
        denied(login(keys), token(current, ISS.replace("east", "west"), AUD, NONCE, 0));
        denied(login(keys), token(current, ISS, AUD, "foreign", 0));
        denied(login(keys), token(current, ISS, AUD, NONCE, -180));
        denied(login(keys), token(current, ISS, AUD, NONCE, 180));
        denied(login(keys), id.substring(0, id.lastIndexOf('.') + 1) + previous.substring(previous.lastIndexOf('.') + 1));
        var malformed = login(keys);
        denied(malformed, "malformed");
        denied(malformed, id);
        denied(new Login(ISS, AUD, NONCE, keys, (uri, bearer) -> "other"), id);
        try {
            new Login(ISS, AUD, NONCE, keys, (uri, bearer) -> { throw new SocketTimeoutException(); })
                .verify(id, "access");
            throw new AssertionError();
        } catch (Login.Unavailable expected) {
            if (expected.getCause() != null) throw new AssertionError();
        }
        var once = login(keys);
        var pool = Executors.newFixedThreadPool(2);
        try {
            Callable<Integer> attempt = () -> {
                try { once.verify(id, "access"); return 1; }
                catch (Login.Rejected expected) { return 0; }
            };
            var results = pool.invokeAll(List.of(attempt, attempt));
            if (results.get(0).get() + results.get(1).get() != 1) throw new AssertionError();
        } finally {
            pool.shutdownNow();
        }
        System.out.println("Java login contract checks passed");
        CacheChecks.run();
        AdminChecks.run();
        SpringChecks.run();
    }
}
