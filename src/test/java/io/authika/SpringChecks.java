package io.authika;

import com.nimbusds.jose.jwk.*;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicInteger;
import org.springframework.boot.SpringBootConfiguration;
import org.springframework.boot.WebApplicationType;
import org.springframework.boot.autoconfigure.EnableAutoConfiguration;
import org.springframework.boot.builder.SpringApplicationBuilder;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.context.annotation.Bean;

/** Starts real Spring Boot applications against loopback fixture servers. */
final class SpringChecks {
    @SpringBootConfiguration
    @EnableAutoConfiguration
    static class Application {}

    @SpringBootConfiguration
    @EnableAutoConfiguration
    static class CustomClient {
        static final Client WEST = Client.demo("http://127.0.0.1:8081/west", "west-web");

        @Bean
        Client west() {
            return WEST;
        }
    }

    private static final String SECRET = "s".repeat(43);
    private static final String RECORD =
        "{\"label\":\"demo\",\"enabled\":true,\"version\":\"00000000-0000-4000-8000-000000000001\"}";

    private static final AtomicInteger lookups = new AtomicInteger();
    private static final List<String> forms = new CopyOnWriteArrayList<>();
    private static volatile String keys;
    private static volatile boolean slow;
    private static volatile String subject = "east-alice";
    private static volatile int adminStatus = 200;

    private static ConfigurableApplicationContext start(Class<?> application, String... properties) {
        return new SpringApplicationBuilder(application).web(WebApplicationType.NONE)
            .properties("spring.main.banner-mode=off").properties(properties).run();
    }

    private static void reply(HttpExchange exchange, int status, String body) throws IOException {
        var bytes = body.getBytes(StandardCharsets.UTF_8);
        exchange.sendResponseHeaders(status, bytes.length);
        try (var output = exchange.getResponseBody()) {
            output.write(bytes);
        }
    }

    private static void keyAnswer(HttpExchange exchange) throws IOException {
        lookups.incrementAndGet();
        if (slow) {
            try {
                Thread.sleep(1500);
            } catch (InterruptedException stopped) {
                return;
            }
        }
        var current = keys;
        reply(exchange, current == null ? 503 : 200, current == null ? "" : current);
    }

    private static void userInfo(HttpExchange exchange) throws IOException {
        reply(exchange, subject == null ? 503 : 200, "{\"sub\":\"" + subject + "\"}");
    }

    private static void administration(HttpExchange exchange) throws IOException {
        forms.add(new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
        reply(exchange, adminStatus, RECORD);
    }

    private static void check(boolean condition, String name) {
        if (!condition) throw new AssertionError(name);
    }

    private static String token(RSAKey key, String realm, String audience, String nonce, int offset) throws Exception {
        return ContractChecks.token(key, "http://127.0.0.1:8081/" + realm, audience, nonce, offset);
    }

    private static String attempt(Client client, String token) {
        return attempt(client.login("nonce"), token);
    }

    private static String attempt(Login login, String token) {
        try {
            return login.verify(token, "access").subject();
        } catch (Login.Rejected denied) {
            return "rejected";
        } catch (Login.Unavailable outage) {
            return "unavailable";
        }
    }

    private static String set(RSAKey... keys) {
        return new JWKSet(Arrays.stream(keys).map(k -> (JWK) k.toPublicJWK()).toList()).toString();
    }

    static void run() throws Exception {
        var issuer = HttpServer.create(new InetSocketAddress("127.0.0.1", 8081), 0);
        var admin = HttpServer.create(new InetSocketAddress("127.0.0.1", 8082), 0);
        var pool = Executors.newCachedThreadPool();
        issuer.setExecutor(pool);
        issuer.createContext("/realms/demo/.well-known/openid-configuration", exchange -> {
            var base = "http://127.0.0.1:8081/realms/demo";
            reply(exchange, 200, "{\"issuer\":\"" + base + "\",\"jwks_uri\":\"" + base
                + "/keys\",\"userinfo_endpoint\":\"" + base + "/userinfo\"}");
        });
        for (var realm : List.of("east", "west", "realms/demo")) {
            issuer.createContext("/" + realm + "/keys", SpringChecks::keyAnswer);
            issuer.createContext("/" + realm + "/userinfo", SpringChecks::userInfo);
        }
        admin.createContext("/api", SpringChecks::administration);
        issuer.start();
        admin.start();
        try {
            signIn(pool);
            administration();
            configuration();
        } finally {
            issuer.stop(0);
            admin.stop(0);
            pool.shutdownNow();
        }
        System.out.println("Spring Boot checks passed");
    }

    private static void signIn(ExecutorService pool) throws Exception {
        var old = new RSAKeyGenerator(2048).keyID("old").generate();
        var next = new RSAKeyGenerator(2048).keyID("next").generate();
        String oldToken = token(old, "east", "east-web", "nonce", 0);
        String nextToken = token(next, "east", "east-web", "nonce", 0);
        keys = set(old);
        try (var context = start(Application.class, "authika.realm=east")) {
            var client = context.getBean(Client.class);
            check(context.getBeansOfType(Admin.class).isEmpty(), "no admin client by default");

            var once = client.login("nonce");
            var results = pool.invokeAll(Collections.nCopies(8, () -> attempt(once, oldToken)));
            int accepted = 0;
            for (var result : results) if (result.get().equals("east-alice")) accepted++;
            check(accepted == 1, "concurrent replay");
            for (var result : pool.invokeAll(Collections.nCopies(8, () -> attempt(client, oldToken)))) {
                check(result.get().equals("east-alice"), "concurrent logins");
            }
            check(lookups.get() == 1, "logins share one key lookup");

            for (var invalid : List.of(token(old, "west", "east-web", "nonce", 0),
                    token(old, "east", "west-web", "nonce", 0), token(old, "east", "east-web", "other", 0),
                    token(old, "east", "east-web", "nonce", -300), "malformed")) {
                check(attempt(client, invalid).equals("rejected"), "invalid token");
            }

            keys = set(next, old);
            check(attempt(client, nextToken).equals("rejected"), "cooldown");
            Thread.sleep(5100);
            check(attempt(client, nextToken).equals("east-alice"), "new key after rollover");
            check(attempt(client, oldToken).equals("east-alice"), "retiring key during rollover");
            check(lookups.get() == 2, "rollover needs one lookup");

            keys = null;
            check(attempt(client, oldToken).equals("east-alice"), "outage keeps keys");
            subject = null;
            check(attempt(client, oldToken).equals("unavailable"), "outage");
            subject = "west-alice";
            check(attempt(client, oldToken).equals("rejected"), "foreign subject");
            subject = "east-alice";
        }
        keys = set(old);
        try (var context = start(Application.class, "authika.realm=west")) {
            check(attempt(context.getBean(Client.class), oldToken).equals("rejected"), "realm isolation");
        }
        try (var context = start(CustomClient.class, "authika.realm=east")) {
            check(context.getBean(Client.class) == CustomClient.WEST, "application beans win");
        }
        // The same subject in two realms gives different identities.
        try (var east = start(Application.class, "authika.realm=east");
                var west = start(Application.class, "authika.realm=west")) {
            check(!east.getBean(Client.class).userInfo("access").equals(west.getBean(Client.class).userInfo("access")),
                "separate identities");
        }
        var realm = "http://127.0.0.1:8081/realms/demo";
        try (var context = start(Application.class, "authika.issuer=" + realm, "authika.audience=web")) {
            var token = ContractChecks.token(old, realm, "web", "nonce", 0);
            check(attempt(context.getBean(Client.class), token).equals("east-alice"), "configured issuer");
        }
        slow = true;
        try (var context = start(Application.class, "authika.realm=east", "authika.timeout=100ms")) {
            long start = System.nanoTime();
            check(attempt(context.getBean(Client.class), oldToken).equals("unavailable")
                && System.nanoTime() - start < 1_000_000_000L, "configured timeout");
        }
        slow = false;
    }

    private static void administration() throws Exception {
        var credential = "authika.admin-credential=east-admin:" + SECRET;
        try (var context = start(Application.class, "authika.realm=east", credential)) {
            var users = context.getBean(Admin.class).users();
            check(users.read("alice").label().equals("demo"), "admin client");
            check(forms.size() == 1 && Arrays.asList(forms.get(0).split("&")).contains("realm=east"), "admin scope");
            adminStatus = 403;
            try {
                users.read("alice");
                throw new AssertionError("denial");
            } catch (Admin.Failure denied) {
                check(denied.code().equals("denied"), "denial");
            }
            for (var name : context.getBeanDefinitionNames()) {
                check(!String.valueOf(context.getBean(name)).contains(SECRET), "redacted " + name);
            }
        }
    }

    /** Startup must fail without repeating the credential, even with debug logging. */
    private static void configuration() throws Exception {
        forms.clear();
        try (var context = start(Application.class)) {
            check(context.getBeansOfType(Client.class).isEmpty(), "inactive without a realm");
        }
        var original = System.err;
        var log = new ByteArrayOutputStream();
        System.setErr(new PrintStream(log, true, StandardCharsets.UTF_8));
        try {
            for (var properties : List.of(
                    new String[] {"authika.realm=east", "authika.admin-credential=west-admin:" + SECRET},
                    new String[] {"authika.realm=east", "authika.admin-credential=platform:" + SECRET},
                    new String[] {"authika.realm=east", "authika.admin-credential="},
                    new String[] {"authika.realm=other"},
                    new String[] {"authika.issuer=http://127.0.0.1:8081/east"},
                    new String[] {"authika.issuer=http://login.example.test", "authika.audience=web"},
                    new String[] {"authika.issuer=http://127.0.0.1:8081/east", "authika.audience=web", "authika.realm=east"},
                    new String[] {"authika.issuer=http://127.0.0.1:8081/east", "authika.audience=web",
                        "authika.admin-credential=east-admin:" + SECRET},
                    new String[] {"authika.realm=east", "authika.timeout=11s"},
                    new String[] {"authika.realm=east", "authika.timeout=0s"},
                    new String[] {"authika.realm=east", "authika.retry-delay=2s",
                        "authika.admin-credential=east-admin:" + SECRET}, new String[] {"authika.realm="})) {
                var settings = Arrays.copyOf(properties, properties.length + 1);
                settings[properties.length] = "debug=true";
                boolean failed = false;
                try (var context = start(Application.class, settings)) {
                    // Startup must not get here.
                } catch (RuntimeException expected) {
                    failed = true;
                    expected.printStackTrace();
                }
                check(failed, "invalid configuration " + properties[0]);
            }
        } finally {
            System.setErr(original);
        }
        check(log.size() > 0 && !log.toString(StandardCharsets.UTF_8).contains(SECRET), "redacted startup failure");
        check(forms.isEmpty(), "foreign credentials are refused locally");
    }

    private SpringChecks() {}
}
