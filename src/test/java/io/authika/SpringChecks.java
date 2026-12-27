package io.authika;

import com.nimbusds.jose.jwk.*;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import io.authika.spring.LoginFactory;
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
    static class CustomKeys {
        static final KeyCache KEYS = new KeyCache("http://127.0.0.1:8081/east");

        @Bean
        KeyCache keys() {
            return KEYS;
        }
    }

    @SpringBootConfiguration
    @EnableAutoConfiguration
    static class CustomLogins {
        @Bean
        LoginFactory westLogins() {
            return new LoginFactory("west", new KeyCache("http://127.0.0.1:8081/west"));
        }
    }

    private static final String SECRET = "s".repeat(43);
    private static final String RECORD =
        "{\"label\":\"demo\",\"enabled\":true,\"version\":\"00000000-0000-4000-8000-000000000001\"}";

    private static final AtomicInteger lookups = new AtomicInteger();
    private static final List<String> forms = new CopyOnWriteArrayList<>();
    private static volatile String keys;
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

    private static String attempt(LoginFactory logins, String token) {
        return attempt(logins.begin("nonce"), token);
    }

    private static String attempt(Login login, String token) {
        try {
            return login.verify(token, "access");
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
        for (var realm : List.of("east", "west")) {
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
            var logins = context.getBean(LoginFactory.class);
            check(context.getBeansOfType(Admin.class).isEmpty(), "no admin client by default");

            var once = logins.begin("nonce");
            var results = pool.invokeAll(Collections.nCopies(8, () -> attempt(once, oldToken)));
            int accepted = 0;
            for (var result : results) if (result.get().equals("east-alice")) accepted++;
            check(accepted == 1, "concurrent replay");
            for (var result : pool.invokeAll(Collections.nCopies(8, () -> attempt(logins, oldToken)))) {
                check(result.get().equals("east-alice"), "concurrent logins");
            }
            check(lookups.get() == 1, "logins share one key lookup");

            for (var invalid : List.of(token(old, "west", "east-web", "nonce", 0),
                    token(old, "east", "west-web", "nonce", 0), token(old, "east", "east-web", "other", 0),
                    token(old, "east", "east-web", "nonce", -180), "malformed")) {
                check(attempt(logins, invalid).equals("rejected"), "invalid token");
            }

            keys = set(next, old);
            check(attempt(logins, nextToken).equals("rejected"), "cooldown");
            Thread.sleep(5100);
            check(attempt(logins, nextToken).equals("east-alice"), "new key after rollover");
            check(attempt(logins, oldToken).equals("east-alice"), "retiring key during rollover");
            check(lookups.get() == 2, "rollover needs one lookup");

            keys = null;
            check(attempt(logins, oldToken).equals("east-alice"), "outage keeps keys");
            subject = null;
            check(attempt(logins, oldToken).equals("unavailable"), "outage");
            subject = "west-alice";
            check(attempt(logins, oldToken).equals("rejected"), "foreign subject");
            subject = "east-alice";
        }
        keys = set(old);
        try (var context = start(Application.class, "authika.realm=west")) {
            check(attempt(context.getBean(LoginFactory.class), oldToken).equals("rejected"), "realm isolation");
        }
        try (var context = start(CustomKeys.class, "authika.realm=east")) {
            check(context.getBean(KeyCache.class) == CustomKeys.KEYS, "application beans win");
        }
        try (var context = start(CustomLogins.class, "authika.realm=east")) {
            check(context.getBeansOfType(LoginFactory.class).keySet().equals(Set.of("westLogins")), "custom logins win");
            var westToken = token(old, "west", "west-web", "nonce", 0);
            subject = "east-alice";
            check(attempt(context.getBean(LoginFactory.class), westToken).equals("east-alice"), "custom realm");
        }
        boolean refused = false;
        try (var context = start(CustomKeys.class, "authika.realm=west")) {
            context.getBean(LoginFactory.class).begin("nonce");
        } catch (IllegalArgumentException expected) {
            refused = true;
        }
        check(refused, "foreign key cache");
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
            check(context.getBeansOfType(LoginFactory.class).isEmpty(), "inactive without a realm");
        }
        var original = System.err;
        var log = new ByteArrayOutputStream();
        System.setErr(new PrintStream(log, true, StandardCharsets.UTF_8));
        try {
            for (var properties : List.of(
                    new String[] {"authika.realm=east", "authika.admin-credential=west-admin:" + SECRET},
                    new String[] {"authika.realm=east", "authika.admin-credential=platform:" + SECRET},
                    new String[] {"authika.realm=east", "authika.admin-credential="},
                    new String[] {"authika.realm=other"}, new String[] {"authika.realm="})) {
                var settings = Arrays.copyOf(properties, properties.length + 1);
                settings[properties.length] = "debug=true";
                boolean failed = false;
                try (var context = start(Application.class, settings)) {
                    // Startup must not get here.
                } catch (RuntimeException expected) {
                    failed = true;
                    expected.printStackTrace();
                }
                check(failed, "invalid configuration " + properties.length);
            }
        } finally {
            System.setErr(original);
        }
        check(log.size() > 0 && !log.toString(StandardCharsets.UTF_8).contains(SECRET), "redacted startup failure");
        check(forms.isEmpty(), "foreign credentials are refused locally");
    }

    private SpringChecks() {}
}
