package io.authika;

import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jose.util.Base64URL;
import com.nimbusds.jose.util.JSONObjectUtils;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.ObjectInputStream;
import java.io.ObjectOutputStream;
import java.net.URI;
import java.net.URLDecoder;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.Callable;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.Executors;

/** Whole sign-ins against an issuer with one-use codes and rotating refresh tokens. */
final class FlowChecks {
    private static final String ISS = "https://login.example.test/realms/demo";
    private static final String CALLBACK = "https://app.example.test/callback";
    private static final Identity ALICE = new Identity(ISS, "east-alice");
    private static RSAKey key;

    private final Map<String, Map<String, String>> grants = new HashMap<>();
    private final List<Map<String, String>> forms = Collections.synchronizedList(new ArrayList<>());
    private final Map<String, Object> document = new HashMap<>(Map.of("issuer", ISS, "jwks_uri", ISS + "/keys",
        "userinfo_endpoint", ISS + "/userinfo", "authorization_endpoint", ISS + "/authorize",
        "token_endpoint", ISS + "/token", "revocation_endpoint", ISS + "/revoke",
        "end_session_endpoint", ISS + "/logout"));
    private final Client client = new Client(ISS, "web", null, null, this::send, System::nanoTime);
    private SignIn flow = client.signIn(CALLBACK);
    private Map<String, Object> change = Map.of();
    private volatile CountDownLatch gate = new CountDownLatch(0);
    private String authorization;
    private int serial;
    private int status = 200;

    private Http.Reply send(URI endpoint, String authorization, String form) throws IOException {
        var path = endpoint.toString().substring(ISS.length());
        switch (path) {
            case "/.well-known/openid-configuration":
                return new Http.Reply(200, JSONObjectUtils.toJSONString(document));
            case "/keys":
                return new Http.Reply(200, new JWKSet(key.toPublicJWK()).toString());
            case "/userinfo":
                return new Http.Reply(200, "{\"sub\":\"east-alice\"}");
            default:
        }
        var fields = fields(form);
        forms.add(fields);
        try {
            gate.await();
            this.authorization = authorization;
            if (status == 0) throw new IOException("private");
            if (status != 200) return new Http.Reply(status, "private");
            return path.equals("/revoke") ? new Http.Reply(200, "") : token(fields);
        } catch (IOException outage) {
            throw outage;
        } catch (Exception unexpected) {
            throw new AssertionError(unexpected);
        }
    }

    private synchronized Http.Reply token(Map<String, String> form) throws Exception {
        var grant = grants.remove(form.getOrDefault("code", form.get("refresh_token")));
        if (grant == null) return new Http.Reply(400, "");
        serial++;
        grants.put("refresh" + serial, grant);
        var answer = new HashMap<String, Object>(Map.of("token_type", "bearer", "access_token", "access" + serial,
            "refresh_token", "refresh" + serial));
        if (form.containsKey("code")) {
            var proof = MessageDigest.getInstance("SHA-256").digest(form.get("code_verifier").getBytes());
            if (!Base64URL.encode(proof).toString().equals(grant.get("code_challenge"))) return new Http.Reply(400, "");
            answer.put("id_token", ContractChecks.token(key, ISS, "web", grant.get("nonce"), 0));
        }
        answer.putAll(change);
        return new Http.Reply(200, JSONObjectUtils.toJSONString(answer));
    }

    private static Map<String, String> fields(String query) {
        var fields = new HashMap<String, String>();
        for (var pair : query.split("&")) {
            var parts = pair.split("=", 2);
            fields.put(parts[0], URLDecoder.decode(parts[1], StandardCharsets.UTF_8));
        }
        return fields;
    }

    /** Act as the browser and return the query of the callback. */
    private String approve(SignIn.Start started, String... change) {
        var request = fields(URI.create(started.url()).getRawQuery());
        var code = "code" + ++serial;
        grants.put(code, request);
        var answer = new HashMap<>(Map.of("code", code, "state", request.get("state"), "iss", ISS));
        for (int i = 0; i < change.length; i += 2) answer.put(change[i], change[i + 1]);
        var pairs = new ArrayList<String>();
        answer.forEach((name, value) -> pairs.add(name + "=" + URLEncoder.encode(value, StandardCharsets.UTF_8)));
        return String.join("&", pairs);
    }

    private Session session() throws Exception {
        var started = flow.start();
        return flow.finish(started.handle(), approve(started));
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
        key = new RSAKeyGenerator(2048).keyID("local").generate();
        whole();
        shared();
        callbacks();
        outages();
        answers();
        options();
        System.out.println("Java sign-in flow checks passed");
    }

    private static void whole() throws Exception {
        var issuer = new FlowChecks();
        var started = issuer.flow.start();
        var request = fields(URI.create(started.url()).getRawQuery());
        equal(List.of(request.get("client_id"), request.get("redirect_uri"), request.get("response_type"),
            request.get("scope"), request.get("code_challenge_method")),
            List.of("web", CALLBACK, "code", "openid", "S256"));
        equal(started.toString().contains(started.handle()), false);
        var session = issuer.flow.finish(started.handle(), issuer.approve(started));
        equal(session.identity(), ALICE);
        equal(issuer.forms.get(0).get("client_id"), "web");
        var first = session.accessToken();
        var second = session.refresh();
        equal(second.equals(first), false);
        equal(second, session.accessToken());

        var bytes = new ByteArrayOutputStream();
        new ObjectOutputStream(bytes).writeObject(session.save());
        var saved = (Session.Saved) new ObjectInputStream(new ByteArrayInputStream(bytes.toByteArray())).readObject();
        equal(saved.toString().contains(saved.refreshToken()), false);
        var resumed = issuer.flow.resume(saved);
        equal(resumed.signOutUrl("https://app.example.test/bye"), ISS + "/logout?id_token_hint=" + saved.idToken()
            + "&post_logout_redirect_uri=https%3A%2F%2Fapp.example.test%2Fbye");
        resumed.signOut();
        resumed.signOut();
        equal(issuer.forms.size(), 3);
        equal(issuer.forms.get(2).get("token"), saved.refreshToken());
        equal(resumed.accessToken() == null, true);
        fails(Login.Rejected.class, resumed::refresh);
        fails(Login.Rejected.class, resumed::save);
        fails(Login.Rejected.class, () -> issuer.flow.resume(new Session.Saved(ISS + "2", saved.audience(),
            saved.subject(), saved.idToken(), saved.accessToken(), saved.refreshToken())));
    }

    /** Simultaneous callers share one refresh. A sign-out during it still ends the new session. */
    private static void shared() throws Exception {
        var issuer = new FlowChecks();
        var session = issuer.session();
        issuer.gate = new CountDownLatch(1);
        var pool = Executors.newFixedThreadPool(5);
        try {
            var tokens = new ArrayList<java.util.concurrent.Future<String>>();
            for (int i = 0; i < 4; i++) tokens.add(pool.submit(session::refresh));
            Thread.sleep(200);
            issuer.gate.countDown();
            for (var token : tokens) equal(token.get(), session.accessToken());
            equal(issuer.forms.size(), 2);

            issuer.gate = new CountDownLatch(1);
            var late = pool.submit(session::refresh);
            Thread.sleep(200);
            var end = pool.submit(() -> { session.signOut(); return null; });
            Thread.sleep(200);
            equal(session.accessToken() == null, true);
            issuer.gate.countDown();
            end.get();
            fails(Login.Rejected.class, () -> {
                try {
                    return late.get();
                } catch (ExecutionException failed) {
                    throw (Exception) failed.getCause();
                }
            });
            equal(issuer.grants.containsKey(issuer.forms.get(3).get("token")), true);
        } finally {
            pool.shutdownNow();
        }
    }

    private static void callbacks() throws Exception {
        var issuer = new FlowChecks();
        var foreign = fields(URI.create(issuer.flow.start().url()).getRawQuery()).get("state");
        for (var change : List.of(List.of("state", "forged"), List.of("state", foreign), List.of("state", "\u00e9"),
                List.of("iss", ISS + "2"), List.of("iss", ""), List.of("code", ""), List.of("error", "access_denied"))) {
            var started = issuer.flow.start();
            for (var query : List.of(issuer.approve(started, change.get(0), change.get(1)), issuer.approve(started))) {
                fails(Login.Rejected.class, () -> issuer.flow.finish(started.handle(), query));
            }
        }
        for (var extra : List.of("&state=x", "&%zz=1")) {
            var started = issuer.flow.start();
            fails(Login.Rejected.class, () -> issuer.flow.finish(started.handle(), issuer.approve(started) + extra));
        }
        var empty = issuer.flow.start();
        fails(Login.Rejected.class, () -> issuer.flow.finish(empty.handle(), null));
        var started = issuer.flow.start();
        var query = issuer.approve(started);
        for (var handle : new String[] {null, "", "x", started.handle() + "\n"}) {
            fails(Login.Rejected.class, () -> issuer.flow.finish(handle, query));
        }
        equal(issuer.forms.size(), 0);
        var pool = Executors.newFixedThreadPool(8);
        try {
            int accepted = 0;
            Callable<Session> attempt = () -> issuer.flow.finish(started.handle(), query);
            for (var result : pool.invokeAll(Collections.nCopies(8, attempt))) {
                try {
                    result.get();
                    accepted++;
                } catch (ExecutionException refused) {
                    equal(refused.getCause() instanceof Login.Rejected, true);
                }
            }
            equal(accepted, 1);
        } finally {
            pool.shutdownNow();
        }
        equal(issuer.forms.size(), 1);
    }

    private static void outages() throws Exception {
        var issuer = new FlowChecks();
        for (int status : new int[] {0, 302, 404, 429, 503, 400, 401}) {
            var kind = status == 400 || status == 401 ? Login.Rejected.class : Login.Unavailable.class;
            var session = issuer.session();
            int before = issuer.forms.size();
            issuer.status = status;
            fails(kind, session::refresh);
            issuer.status = 200;
            fails(Login.Rejected.class, session::refresh);
            equal(session.accessToken() == null, true);
            equal(issuer.forms.size(), before + 1);
        }
        for (var endpoint : new Object[] {null, "https://other.example.test/token"}) {
            var missing = new FlowChecks();
            missing.document.put("token_endpoint", endpoint);
            fails(Login.Unavailable.class, missing::session);
            equal(missing.forms.size(), 0);
        }
    }

    private static void answers() throws Exception {
        var issuer = new FlowChecks();
        for (var name : List.of("token_type", "access_token", "refresh_token", "id_token")) {
            for (var value : new Object[] {null, 1, "a b"}) {
                issuer.change = Collections.singletonMap(name, value);
                fails(Login.Rejected.class, issuer::session);
            }
        }
        issuer.change = Map.of();
        var session = issuer.session();
        issuer.change = Map.of("refresh_token", session.save().refreshToken());
        fails(Login.Rejected.class, session::refresh);
        issuer.change = Map.of();
        var secret = "s".repeat(43);
        issuer.forms.clear();
        issuer.flow = issuer.client.signIn(CALLBACK, secret, "openid profile", new MemoryStore());
        issuer.session();
        equal(issuer.authorization, "Basic " + Base64.getEncoder().encodeToString(("web:" + secret).getBytes()));
        equal(issuer.forms.get(0).containsKey("client_id"), false);
    }

    private static void options() throws Exception {
        var client = new FlowChecks().client;
        var store = new MemoryStore();
        for (var uri : new String[] {null, "", "/callback", "http://app.example.test/", "http://localhost/", CALLBACK + "#x",
                "https://u@app.example.test/", CALLBACK + "\n", "https:app"}) {
            fails(IllegalArgumentException.class, () -> client.signIn(uri));
        }
        client.signIn("http://127.0.0.1:9000/callback?from=login");
        client.signIn("http://[::1]:9000/callback");
        for (var scope : new String[] {null, "", "profile", "openid  profile", "openid " + "a".repeat(256)}) {
            fails(IllegalArgumentException.class, () -> client.signIn(CALLBACK, null, scope, store));
        }
        fails(IllegalArgumentException.class, () -> client.signIn(CALLBACK, "a b", "openid", store));
        fails(IllegalArgumentException.class, () -> client.signIn(CALLBACK, null, "openid", null));

        var pending = new TransactionStore.Pending("state", "nonce", "verifier");
        equal(pending.toString().contains("verifier"), false);
        store.put("old", pending, Duration.ZERO);
        equal(store.take("old") == null, true);
        for (int i = 0; i <= 10000; i++) store.put("key" + i, pending, Duration.ofMinutes(1));
        equal(store.take("key0") == null, true);
        equal(store.take("key10000"), pending);
        equal(store.take("key10000") == null, true);
    }

    private FlowChecks() {}
}
