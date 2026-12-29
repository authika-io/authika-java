package io.authika;

import com.nimbusds.jose.*;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.*;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jwt.*;
import java.io.IOException;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.URI;
import java.time.Duration;
import java.time.Instant;
import java.util.*;
import java.util.concurrent.*;

public final class ContractChecks {
    private static final String ISS = "http://127.0.0.1:8081/east";
    private static final String AUD = "east-web";
    private static final String NONCE = "fixture-nonce";
    private static final Identity ALICE = new Identity(ISS, "east-alice");

    /** Answer session checks. The keys are pinned, so there is no other request. */
    private static Client client(String jwks, int status, String body) {
        return Client.demo(ISS, AUD, KeyCache.parse(jwks), (uri, authorization, form) -> {
            if (!uri.toString().equals(ISS + "/userinfo") || !authorization.equals("Bearer access")) throw new AssertionError();
            if (status == 0) throw new IOException("private");
            return new Http.Reply(status, body);
        }, System::nanoTime);
    }

    private static Login login(String jwks) {
        return client(jwks, 200, "{\"sub\":\"east-alice\",\"name\":\"Alice\"}").login(NONCE);
    }

    private static void check(boolean condition, String name) {
        if (!condition) throw new AssertionError(name);
    }

    private static void refused(Runnable attempt, String message) {
        try {
            attempt.run();
        } catch (IllegalArgumentException expected) {
            check(message.equals(expected.getMessage()), message);
            return;
        }
        throw new AssertionError("Unexpected acceptance");
    }

    static String token(RSAKey key, String issuer, String audience, String nonce, int offset) throws Exception {
        var now = Instant.now().plusSeconds(offset);
        var claims = new JWTClaimsSet.Builder().issuer(issuer).audience(audience).subject("east-alice")
            .claim("nonce", nonce).issueTime(Date.from(now)).expirationTime(Date.from(now.plusSeconds(300))).build();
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
        check(login(both).verify(previous, "access").equals(ALICE), "retiring key");
        check(login(both).verify(id, "access").equals(ALICE), "current key");
        denied(login(keys), previous);
        denied(login(keys), token(current, ISS, "west-web", NONCE, 0));
        denied(login(keys), token(current, ISS.replace("east", "west"), AUD, NONCE, 0));
        denied(login(keys), token(current, ISS, AUD, "foreign", 0));
        denied(login(keys), token(current, ISS, AUD, NONCE, -300));
        denied(login(keys), token(current, ISS, AUD, NONCE, 180));
        denied(login(keys), id.substring(0, id.lastIndexOf('.') + 1) + previous.substring(previous.lastIndexOf('.') + 1));
        var malformed = login(keys);
        denied(malformed, "malformed");
        denied(malformed, id);
        sessions(keys, id);
        configuration(keys);
        deadline();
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
        FlowChecks.run();
        MachineChecks.run();
        AdminChecks.run();
        SpringChecks.run();
    }

    private static void sessions(String keys, String id) throws Exception {
        denied(client(keys, 200, "{\"sub\":\"other\"}").login(NONCE), id);
        check(client(keys, 200, "{\"sub\":\"east-alice\"}").userInfo("access").equals(ALICE), "live session");
        for (var token : new String[] {null, "", "a b", "access\n", "a".repeat(257)}) {
            try {
                client(keys, 200, "").userInfo(token);
                throw new AssertionError("Unexpected acceptance");
            } catch (Login.Rejected expected) {
                // Refused without a request.
            }
        }
        for (int status : new int[] {200, 401, 403}) {
            for (var body : status == 200 ? new String[] {null, "", "[]", "{}", "{\"sub\":1}"} : new String[] {""}) {
                try {
                    client(keys, status, body).userInfo("access");
                    throw new AssertionError("Unexpected acceptance");
                } catch (Login.Rejected expected) {
                    check(expected.getCause() == null, "no detail");
                }
            }
        }
        for (int status : new int[] {0, 302, 404, 429, 500, 503}) {
            try {
                client(keys, status, "{\"sub\":\"east-alice\"}").login(NONCE).verify(id, "access");
                throw new AssertionError("Unexpected acceptance");
            } catch (Login.Unavailable expected) {
                check(expected.getCause() == null, "no detail");
            }
        }
    }

    private static void configuration(String keys) {
        var long10 = Duration.ofSeconds(10);
        for (var issuer : new String[] {"https://login.example.test", "https://login.example.test:8443/realms/demo",
                "http://127.0.0.1:8080/realms/demo", "http://[::1]:8080"}) {
            new Client(issuer, "web", long10, keys);
        }
        for (var issuer : new String[] {null, "", "http://login.example.test", "http://localhost:80", "ftp://a",
                "http://127.0.0.1.example.test", "https://login.example.test/", "https://u@login.example.test",
                "https://login.example.test/a?b", "https://login.example.test/../a", "https://login.example.test\n",
                "https://login.example.test/" + "a".repeat(500)}) {
            refused(() -> new Client(issuer, "web"), "Invalid issuer");
        }
        for (var limit : new Duration[] {null, Duration.ZERO, Duration.ofNanos(1), Duration.ofMillis(-1),
                long10.plusMillis(1)}) {
            refused(() -> new Client(ISS, "web", limit), "Invalid timeout");
        }
        refused(() -> new Client(ISS, ""), "Invalid audience");
        refused(() -> new Client(ISS, "web").login(""), "Invalid nonce");
        refused(() -> new Client(ISS, "web", long10, "{\"keys\":[]}"), "Invalid trusted key set");
        refused(() -> Client.demo(ISS, "west-web"), "Invalid issuer");
        refused(() -> Client.demo("https://login.example.test", "east-web"), "Invalid issuer");
    }

    /** One byte at a time must not extend the limit. */
    private static void deadline() throws Exception {
        try (var server = new ServerSocket(0, 5, InetAddress.getByName("127.0.0.1"))) {
            var slow = new Thread(() -> {
                try (var socket = server.accept()) {
                    var output = socket.getOutputStream();
                    output.write("HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n".getBytes());
                    for (int i = 0; i < 100; i++) {
                        output.write(' ');
                        output.flush();
                        Thread.sleep(50);
                    }
                } catch (Exception closed) {
                    // The client gave up.
                }
            });
            slow.setDaemon(true);
            slow.start();
            long start = System.nanoTime();
            try {
                Http.send(URI.create("http://127.0.0.1:" + server.getLocalPort()), null, null, 1000,
                    Duration.ofMillis(300));
                throw new AssertionError("Unexpected answer");
            } catch (IOException expected) {
                check(System.nanoTime() - start < 2_000_000_000L, "deadline");
            }
        }
    }
}
