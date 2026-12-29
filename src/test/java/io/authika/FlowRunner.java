package io.authika;

import com.nimbusds.jose.util.JSONObjectUtils;
import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.Executors;

/** Runs sign-ins and machine clients for the shared live tests. One JSON command and one answer per line. */
public final class FlowRunner {
    private SignIn signIn;
    private Session session;
    private ServiceTokens tokens;
    private Inspector inspector;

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
                return Map.of("access_token", session.refresh());
            }
            case "sign_out" -> {
                session.signOut();
                return Map.of();
            }
            case "service" -> {
                tokens = new Client((String) in.get("issuer"), (String) in.get("audience"))
                    .serviceTokens((String) in.get("client_secret"), (String) in.get("scope"));
                return Map.of();
            }
            case "get" -> {
                return twice(tokens::get);
            }
            case "inspector" -> {
                inspector = new Client((String) in.get("issuer"), (String) in.get("audience"))
                    .inspector((String) in.get("client_secret"));
                return Map.of();
            }
            case "inspect" -> {
                return report(inspector.inspect((String) in.get("token")));
            }
            default -> {
                return report(inspector.authorize((String) in.get("header"), (String) in.get("scope")));
            }
        }
    }

    /** Two callers must get the same token. */
    private static Map<String, Object> twice(Callable<String> call) throws Exception {
        var pool = Executors.newFixedThreadPool(2);
        try {
            var both = pool.invokeAll(List.of(call, call));
            var token = both.get(0).get();
            return Map.of("access_token", token, "shared", token.equals(both.get(1).get()));
        } catch (ExecutionException failed) {
            throw (Exception) failed.getCause();
        } finally {
            pool.shutdown();
        }
    }

    private static Map<String, Object> report(Inspection found) {
        var result = new HashMap<String, Object>();
        result.put("active", found.active());
        result.put("client_id", found.clientId());
        result.put("scopes", List.copyOf(found.scopes()));
        return result;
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
