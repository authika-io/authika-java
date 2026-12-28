package io.authika;

import com.nimbusds.jose.util.JSONObjectUtils;
import java.io.IOException;
import java.net.URI;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.Callable;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicLong;

/** Machine clients and token inspection against an issuer whose clock the test moves. */
final class MachineChecks {
    private static final String ISS = "https://login.example.test/realms/demo";
    private static final String SECRET = "s".repeat(43);
    private static final long SECOND = 1_000_000_000L;

    private final AtomicLong now = new AtomicLong(-5);
    private final List<String> forms = Collections.synchronizedList(new ArrayList<>());
    private String introspection = ISS + "/introspect";
    private Map<String, Object> change = Map.of();
    private String answer = "{\"active\":false}";
    private volatile String authorization;
    private int status = 200;
    private int serial;

    private synchronized Http.Reply send(URI endpoint, String authorization, String form) throws IOException {
        if (form == null) {
            return new Http.Reply(200, JSONObjectUtils.toJSONString(Map.of("issuer", ISS, "jwks_uri", ISS + "/keys",
                "userinfo_endpoint", ISS + "/userinfo", "token_endpoint", ISS + "/token",
                "introspection_endpoint", introspection)));
        }
        forms.add(form);
        this.authorization = authorization;
        if (status == 0) throw new IOException("private");
        if (status != 200) return new Http.Reply(status, "private");
        if (endpoint.getPath().endsWith("/introspect")) return new Http.Reply(200, answer);
        var token = new HashMap<String, Object>(Map.of("token_type", "Bearer", "access_token", "token" + ++serial,
            "expires_in", 120, "scope", "demo.read"));
        token.putAll(change);
        return new Http.Reply(200, JSONObjectUtils.toJSONString(token));
    }

    private Client client(String audience) {
        return new Client(ISS, audience, null, null, this::send, now::get);
    }

    private ServiceTokens tokens() {
        return client("service").serviceTokens(SECRET, "demo.read");
    }

    private static void equal(Object actual, Object expected) {
        if (!expected.equals(actual)) throw new AssertionError("Unexpected value");
    }

    private static void fails(Class<? extends Exception> kind, Callable<?> attempt) throws Exception {
        try {
            attempt.call();
        } catch (Exception error) {
            if (kind.isInstance(error) && error.getCause() == null) return;
            throw error;
        }
        throw new AssertionError("Unexpected acceptance");
    }

    static void run() throws Exception {
        renewal();
        encoding();
        outage();
        answers();
        inspection();
        unclear();
        System.out.println("Java machine client checks passed");
    }

    private static void renewal() throws Exception {
        var issuer = new MachineChecks();
        var tokens = issuer.tokens();
        var pool = Executors.newFixedThreadPool(4);
        try {
            for (var token : pool.invokeAll(Collections.nCopies(4, (Callable<String>) tokens::get))) {
                equal(token.get(), "token1");
            }
        } finally {
            pool.shutdownNow();
        }
        equal(issuer.forms.size(), 1);
        // The order of the fields is not fixed.
        equal(Set.of(issuer.forms.get(0).split("&")), Set.of("grant_type=client_credentials", "scope=demo.read"));
        equal(issuer.authorization, "Basic " + Base64.getEncoder().encodeToString(("service:" + SECRET).getBytes()));
        issuer.now.addAndGet(89 * SECOND);
        equal(tokens.get(), "token1");
        issuer.now.addAndGet(SECOND);
        equal(tokens.get(), "token2");
        issuer.change = Map.of("expires_in", 10);
        issuer.now.addAndGet(90 * SECOND);
        equal(tokens.get(), "token3");
        issuer.now.addAndGet(4 * SECOND);
        equal(tokens.get(), "token3");
        issuer.now.addAndGet(SECOND);
        equal(tokens.get(), "token4");
    }

    private static void encoding() throws Exception {
        var issuer = new MachineChecks();
        issuer.client("a+b:c d").serviceTokens(SECRET, "demo.read").get();
        equal(issuer.authorization, "Basic " + Base64.getEncoder().encodeToString(("a%2Bb%3Ac+d:" + SECRET).getBytes()));
    }

    private static void outage() throws Exception {
        var issuer = new MachineChecks();
        var tokens = issuer.tokens();
        equal(tokens.get(), "token1");
        issuer.status = 0;
        issuer.now.addAndGet(90 * SECOND);
        equal(tokens.get(), "token1");
        equal(tokens.get(), "token1");
        equal(issuer.forms.size(), 2);
        issuer.now.addAndGet(30 * SECOND);
        fails(Login.Unavailable.class, tokens::get);
        fails(Login.Unavailable.class, tokens::get);
        equal(issuer.forms.size(), 3);
        issuer.status = 401;
        issuer.now.addAndGet(5 * SECOND);
        fails(Login.Rejected.class, tokens::get);
        fails(Login.Rejected.class, tokens::get);
        equal(issuer.forms.size(), 4);
        issuer.status = 200;
        issuer.now.addAndGet(5 * SECOND);
        equal(tokens.get(), "token2");
    }

    private static void answers() throws Exception {
        var issuer = new MachineChecks();
        var wrong = Map.of("token_type", List.of("mac", 1), "access_token", List.of("a b", 1),
            "expires_in", List.of(0, "120", 1.5, -1), "scope", List.of("other", 1));
        for (var entry : wrong.entrySet()) {
            for (var value : entry.getValue()) {
                issuer.change = Map.of(entry.getKey(), value);
                fails(Login.Rejected.class, issuer.tokens()::get);
            }
            issuer.change = Collections.singletonMap(entry.getKey(), null);
            if (entry.getKey().equals("scope")) issuer.tokens().get();
            else fails(Login.Rejected.class, issuer.tokens()::get);
        }
        var client = issuer.client("service");
        for (var options : new String[][] {{null, "a"}, {"", "a"}, {"a b", "a"}, {SECRET, null}, {SECRET, ""},
                {SECRET, "a  b"}, {SECRET, "a\"b"}, {SECRET, "a\n"}}) {
            fails(IllegalArgumentException.class, () -> client.serviceTokens(options[0], options[1]));
        }
        fails(IllegalArgumentException.class, () -> client.inspector(null));
    }

    private static void inspection() throws Exception {
        var issuer = new MachineChecks();
        var inspector = issuer.client("api").inspector(SECRET);
        issuer.answer = "{\"active\":true,\"client_id\":\"service\",\"scope\":\"demo.read demo.write\",\"sub\":\"x\"}";
        var expected = new Inspection(true, "service", Set.of("demo.read", "demo.write"));
        equal(inspector.inspect("token"), expected);
        equal(inspector.inspect("token"), expected);
        equal(inspector.authorize("bearer token", "demo.write"), expected);
        equal(issuer.forms, Collections.nCopies(3, "token=token"));
        for (var input : new String[][] {{"Bearer token", "demo"}, {"token", "demo.read"}, {"Basic token", "demo.read"},
                {"Bearer  token", "demo.read"}, {null, "demo.read"}, {"Bearer token\n", "demo.read"}}) {
            fails(Login.Rejected.class, () -> inspector.authorize(input[0], input[1]));
        }
        issuer.answer = "{\"active\":false,\"client_id\":\"service\",\"scope\":\"demo.read\"}";
        equal(inspector.inspect("token"), new Inspection(false, null, Set.of()));
        fails(Login.Rejected.class, () -> inspector.authorize("Bearer token", "demo.read"));
        issuer.forms.clear();
        for (var token : new String[] {null, "", "a b", "a".repeat(257)}) equal(inspector.inspect(token).active(), false);
        equal(issuer.forms.size(), 0);
    }

    private static void unclear() throws Exception {
        var issuer = new MachineChecks();
        var inspector = issuer.client("api").inspector(SECRET);
        for (int status : new int[] {0, 302, 400, 401, 403, 404, 429, 503}) {
            issuer.status = status;
            fails(Login.Unavailable.class, () -> inspector.inspect("token"));
            fails(Login.Unavailable.class, () -> inspector.authorize("Bearer token", "demo.read"));
        }
        issuer.status = 200;
        for (var answer : new String[] {"", "null", "[]", "{}", "{\"active\":\"true\"}", "{\"active\":true}",
                "{\"active\":true,\"client_id\":\"\"}", "{\"active\":true,\"client_id\":\"a\",\"scope\":1}"}) {
            issuer.answer = answer;
            fails(Login.Unavailable.class, () -> inspector.inspect("token"));
        }
        issuer.introspection = "https://other.example.test/introspect";
        issuer.forms.clear();
        fails(Login.Unavailable.class, () -> issuer.client("api").inspector(SECRET).inspect("token"));
        equal(issuer.forms.size(), 0);
    }

    private MachineChecks() {}
}
