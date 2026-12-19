package io.authika;

import com.nimbusds.jose.util.JSONObjectUtils;
import java.nio.charset.StandardCharsets;

/** Test-only adapter for Authika's synthetic SDK harness. */
public final class Live {
    public static void main(String[] args) {
        try {
            var data = JSONObjectUtils.parse(new String(System.in.readNBytes(32768), StandardCharsets.UTF_8));
            var issuer = (String) data.get("issuer");
            var login = new Login(issuer, (String) data.get("audience"), (String) data.get("nonce"),
                JSONObjectUtils.toJSONString(JSONObjectUtils.getJSONObject(data, "jwks")));
            var id = (String) data.get("id_token");
            var access = (String) data.get("access_token");
            var expected = issuer.substring(issuer.lastIndexOf('/') + 1) + "-alice";
            if (!expected.equals(login.verify(id, access))) throw new IllegalStateException();
            try {
                login.verify(id, access);
                throw new IllegalStateException();
            } catch (Login.Rejected replay) {
                System.out.println("Java verification, UserInfo and replay passed");
            }
        } catch (Exception invalid) {
            throw new IllegalStateException("Synthetic login failed");
        }
    }
}
