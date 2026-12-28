package io.authika;

import com.nimbusds.jose.util.JSONObjectUtils;
import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;
import java.util.concurrent.Callable;
import java.util.concurrent.Executors;

/** Runs one sign-in at a time for the shared flow test. One JSON command and one answer per line. */
public final class FlowRunner {
    private SignIn signIn;
    private Session session;

    private Map<String, Object> run(Map<String, Object> in) throws Exception {
        switch ((String) in.get("command")) {
            case "configure" -> {
                signIn = new Client((String) in.get("issuer"), (String) in.get("audience")).signIn(
                    (String) in.get("redirect_uri"), (String) in.get("client_secret"), "openid", new MemoryStore());
                return Map.of();
            }
            case "start" -> {
                var started = signIn.start();
                return Map.of("url", started.url(), "handle", started.handle());
            }
            case "finish" -> {
                session = signIn.finish((String) in.get("handle"), (String) in.get("query"));
                return Map.of("issuer", session.identity().issuer(), "sub", session.identity().subject(),
                    "access_token", session.accessToken());
            }
            case "refresh" -> {
                var pool = Executors.newFixedThreadPool(2);
                try {
                    Callable<String> refresh = session::refresh;
                    var both = pool.invokeAll(List.of(refresh, refresh));
                    var token = both.get(0).get();
                    return Map.of("access_token", token, "shared", token.equals(both.get(1).get()));
                } catch (java.util.concurrent.ExecutionException failed) {
                    throw (Exception) failed.getCause();
                } finally {
                    pool.shutdown();
                }
            }
            default -> {
                session.signOut();
                return Map.of();
            }
        }
    }

    public static void main(String[] args) throws Exception {
        var runner = new FlowRunner();
        var input = new BufferedReader(new InputStreamReader(System.in, StandardCharsets.UTF_8));
        for (String line; (line = input.readLine()) != null;) {
            Map<String, ?> answer;
            try {
                answer = runner.run(JSONObjectUtils.parse(line));
            } catch (Login.Rejected denied) {
                answer = Map.of("error", "denied");
            } catch (Login.Unavailable outage) {
                answer = Map.of("error", "unavailable");
            }
            System.out.println(JSONObjectUtils.toJSONString(answer));
        }
    }
}
