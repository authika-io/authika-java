package io.authika;

import com.nimbusds.jose.jwk.*;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jose.util.JSONObjectUtils;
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
    private final Client client = Client.demo(ISS, AUD, null, this::send, now::get);

    private Http.Reply send(URI endpoint, String authorization, String form) throws IOException {
        if (authorization != null) return new Http.Reply(200, "{\"sub\":\"east-alice\"}");
        try {
            return new Http.Reply(200, fetch(endpoint));
        } catch (IOException outage) {
            throw outage;
        } catch (Exception unexpected) {
            throw new AssertionError(unexpected);
        }
    }

    private String fetch(URI endpoint) throws Exception {
        if (!endpoint.toString().equals(ISS + "/keys")) throw new AssertionError();
        fetches.incrementAndGet();
        return answer.call();
    }

    private String attempt(String token) {
        try {
            return client.login("nonce").verify(token, "access").subject();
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
        var fourth = new RSAKey.Builder(oldPublic).keyID("fourth").build();
        var encryption = new RSAKey.Builder(nextPublic).keyUse(KeyUse.ENCRYPTION).build();
        for (var invalid : List.of("{\"keys\":[]}", "{}", "[]", set(oldPublic, nextPublic, third, fourth),
                set(oldPublic, encryption), "{\"keys\":[" + oldPublic + "," + oldPublic + "]}",
                "{\"keys\":[" + old + "]}",
                "{\"keys\":[" + oldPublic + ",{\"kty\":\"EC\",\"kid\":\"ec\"}]}")) {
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

        KeyCache.parse(set(oldPublic, nextPublic, third));
        discovery(set(oldPublic));
        System.out.println("Java key cache checks passed");
    }

    /** A configured issuer is asked for its endpoints once, and only endpoints below it count. */
    private static void discovery(String keys) throws Exception {
        var realm = "https://login.example.test/realms/demo";
        var valid = document(realm, realm + "/keys", realm + "/userinfo");
        var now = new AtomicLong();
        for (var body : new String[] {valid, null, "", "[]", "{}", document(realm + "2", realm + "/keys", realm + "/userinfo"),
                document(realm, "https://other.example.test/keys", realm + "/userinfo"),
                document(realm, realm + "/../other/keys", realm + "/userinfo"),
                document(realm, realm + "/keys", realm + "2/userinfo")}) {
            var urls = new ArrayList<String>();
            var answer = new AtomicReference<>(body);
            var cache = new KeyCache(realm, null, endpoint -> {
                urls.add(endpoint.toString().substring(realm.length()));
                return endpoint.getPath().endsWith("openid-configuration") ? answer.get() : keys;
            }, now::get);
            if (valid.equals(body)) {
                if (cache.find("old") == null) throw new AssertionError();
                equal(cache.locate().userInfo().toString(), realm + "/userinfo");
                equal(urls, List.of("/.well-known/openid-configuration", "/keys"));
                continue;
            }
            for (Callable<?> attempt : List.<Callable<?>>of(() -> cache.find("old"), cache::locate)) {
                try {
                    attempt.call();
                } catch (IOException expected) {
                    continue;
                }
                throw new AssertionError("Unexpected acceptance");
            }
            equal(urls.size(), 1);
            answer.set(valid);
            now.addAndGet(5 * SECOND);
            if (cache.find("old") == null) throw new AssertionError();
        }
    }

    private static String document(String issuer, String keys, String userInfo) {
        return JSONObjectUtils.toJSONString(Map.of("issuer", issuer, "jwks_uri", keys, "userinfo_endpoint", userInfo));
    }

    private CacheChecks() {}
}
