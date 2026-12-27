package io.authika;

import com.nimbusds.jose.jwk.*;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import java.io.IOException;
import java.net.URI;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.*;

/** Key rotation, outage and revocation through the shared cache. */
final class CacheChecks {
    private static final String ISS = "http://127.0.0.1:8081/east";
    private static final String AUD = "east-web";
    private static final long SECOND = 1_000_000_000L;

    private final AtomicLong now = new AtomicLong(-5);
    private final AtomicInteger fetches = new AtomicInteger();
    private volatile Callable<String> answer;
    private final KeyCache cache = new KeyCache(ISS, this::fetch, now::get);

    private String fetch(URI endpoint) throws Exception {
        if (!endpoint.toString().equals(ISS + "/keys")) throw new AssertionError();
        fetches.incrementAndGet();
        return answer.call();
    }

    private String attempt(String token) {
        var login = new Login(ISS, AUD, "nonce", cache, (uri, bearer) -> "east-alice");
        try {
            return login.verify(token, "access");
        } catch (Login.Rejected denied) {
            return "rejected";
        } catch (Login.Unavailable outage) {
            if (outage.getCause() != null) throw new AssertionError();
            return "unavailable";
        }
    }

    private static void equal(Object actual, Object expected) {
        if (!expected.equals(actual)) throw new AssertionError("Expected " + expected + ", got " + actual);
    }

    private static String set(RSAKey... keys) {
        return new JWKSet(Arrays.stream(keys).map(k -> (JWK) k).toList()).toString(false);
    }

    private static String token(RSAKey key) throws Exception {
        return ContractChecks.token(key, ISS, AUD, "nonce", 0);
    }

    static void run() throws Exception {
        var old = new RSAKeyGenerator(2048).keyID("old").generate();
        var next = new RSAKeyGenerator(2048).keyID("next").generate();
        var oldPublic = old.toPublicJWK();
        var nextPublic = next.toPublicJWK();
        String oldToken = token(old), nextToken = token(next);

        var rollover = new CacheChecks();
        rollover.answer = () -> set(oldPublic);
        equal(rollover.attempt(oldToken), "east-alice");
        rollover.answer = () -> set(nextPublic, oldPublic);
        equal(rollover.attempt(nextToken), "rejected");
        equal(rollover.fetches.get(), 1);
        rollover.now.addAndGet(5 * SECOND);
        equal(rollover.attempt(nextToken), "east-alice");
        equal(rollover.attempt(oldToken), "east-alice");
        equal(rollover.fetches.get(), 2);

        var outage = new CacheChecks();
        outage.answer = () -> set(oldPublic);
        equal(outage.attempt(oldToken), "east-alice");
        outage.answer = () -> { throw new IOException("private"); };
        outage.now.addAndGet(59 * SECOND);
        equal(outage.attempt(nextToken), "unavailable");
        equal(outage.attempt(oldToken), "east-alice");
        outage.now.addAndGet(5 * SECOND);
        equal(outage.attempt(oldToken), "unavailable");
        equal(outage.attempt(oldToken), "unavailable");
        equal(outage.fetches.get(), 3);

        var third = new RSAKey.Builder(oldPublic).keyID("third").build();
        var encryption = new RSAKey.Builder(nextPublic).keyUse(KeyUse.ENCRYPTION).build();
        for (var invalid : List.of("{\"keys\":[]}", "{}", "[]", set(oldPublic, nextPublic, third),
                set(oldPublic, encryption), "{\"keys\":[" + oldPublic + "," + oldPublic + "]}",
                "{\"keys\":[" + old + "]}")) {
            var revoked = new CacheChecks();
            revoked.answer = () -> set(oldPublic);
            equal(revoked.attempt(oldToken), "east-alice");
            revoked.answer = () -> invalid;
            revoked.now.addAndGet(5 * SECOND);
            equal(revoked.attempt(nextToken), "rejected");
            equal(revoked.attempt(oldToken), "rejected");
        }

        var shared = new CacheChecks();
        shared.answer = () -> { Thread.sleep(50); return set(oldPublic); };
        var pool = Executors.newFixedThreadPool(8);
        try {
            Callable<String> task = () -> shared.attempt(oldToken);
            for (var result : pool.invokeAll(Collections.nCopies(8, task))) equal(result.get(), "east-alice");
        } finally {
            pool.shutdownNow();
        }
        equal(shared.fetches.get(), 1);

        for (Runnable invalid : List.<Runnable>of(
                () -> new KeyCache("http://127.0.0.1:8081/other"),
                () -> new Login("http://127.0.0.1:8081/west", "west-web", "nonce", shared.cache))) {
            try {
                invalid.run();
            } catch (IllegalArgumentException expected) {
                continue;
            }
            throw new AssertionError("Unexpected acceptance");
        }
        System.out.println("Java key cache checks passed");
    }

    private CacheChecks() {}
}
