package io.authika;

import com.nimbusds.jose.util.JSONArrayUtils;
import com.nimbusds.jose.util.JSONObjectUtils;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/** Reads sign-ins from the shared case runner on stdin and prints their outcomes. */
public final class Cases {
    public static void main(String[] args) throws Exception {
        var in = JSONObjectUtils.parse(new String(System.in.readAllBytes(), StandardCharsets.UTF_8));
        var client = new Client((String) in.get("issuer"), (String) in.get("audience"));
        var outcomes = new ArrayList<Object>();
        for (var login : (List<?>) in.get("logins")) {
            if (outcomes.size() == 1) Thread.sleep((long) (((Number) in.get("pause")).doubleValue() * 1000));
            var item = (Map<?, ?>) login;
            try {
                client.login((String) item.get("nonce"))
                    .verify((String) item.get("id_token"), (String) item.get("access_token"));
                outcomes.add("ok");
            } catch (Login.Rejected denied) {
                outcomes.add("denied");
            } catch (Login.Unavailable outage) {
                outcomes.add("unavailable");
            }
        }
        System.out.println(JSONArrayUtils.toJSONString(outcomes));
    }
}
