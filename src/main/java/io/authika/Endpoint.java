package io.authika;

import java.net.URI;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.function.Function;
import java.util.regex.Pattern;

/** Sends forms of one application to the issuer. The secret is null for a public client. */
final class Endpoint {
    private static final Pattern OPAQUE = Pattern.compile("[A-Za-z0-9_-]{1,256}");

    private final Client client;
    private final String secret;

    Endpoint(Client client, String secret) {
        this.client = client;
        this.secret = secret;
    }

    /** Send a form once. A lost answer may have used up the code or token. */
    String post(Function<KeyCache.Endpoints, URI> choice, Map<String, String> fields)
            throws Login.Rejected, Login.Unavailable {
        var form = new LinkedHashMap<>(fields);
        String authorization = null;
        if (secret == null) {
            form.put("client_id", client.audience());
        } else {
            // Form-encoded before joining (RFC 6749 section 2.3.1). Secrets need no encoding.
            var credential = URLEncoder.encode(client.audience(), StandardCharsets.UTF_8) + ":" + secret;
            authorization = "Basic "
                + Base64.getEncoder().encodeToString(credential.getBytes(StandardCharsets.UTF_8));
        }
        return client.post(client.endpoint(choice), authorization, encode(form));
    }

    static boolean opaque(String value) {
        return value != null && OPAQUE.matcher(value).matches();
    }

    static String encode(Map<String, String> fields) {
        var result = new StringBuilder();
        fields.forEach((name, value) -> result.append(result.isEmpty() ? "" : "&").append(name).append('=')
            .append(URLEncoder.encode(value, StandardCharsets.UTF_8)));
        return result.toString();
    }
}
