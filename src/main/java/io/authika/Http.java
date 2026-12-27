package io.authika;

import java.io.IOException;
import java.net.HttpURLConnection;
import java.net.Proxy;
import java.net.URI;
import java.nio.charset.StandardCharsets;

/** Fixed-destination requests without redirects, proxies or caching. */
final class Http {
    record Reply(int status, String body) {}

    static final class TooLarge extends IOException {}

    static Reply send(URI endpoint, String bearer, String form, int limit) throws IOException {
        var connection = (HttpURLConnection) endpoint.toURL().openConnection(Proxy.NO_PROXY);
        try {
            connection.setInstanceFollowRedirects(false);
            connection.setUseCaches(false);
            connection.setConnectTimeout(3000);
            connection.setReadTimeout(3000);
            if (bearer != null) connection.setRequestProperty("Authorization", "Bearer " + bearer);
            if (form != null) {
                var body = form.getBytes(StandardCharsets.UTF_8);
                connection.setRequestMethod("POST");
                connection.setDoOutput(true);
                // Streaming mode stops the JDK from silently resending a failed POST.
                connection.setFixedLengthStreamingMode(body.length);
                connection.setRequestProperty("Content-Type", "application/x-www-form-urlencoded");
                try (var output = connection.getOutputStream()) {
                    output.write(body);
                }
            }
            int status = connection.getResponseCode();
            if (status != 200) return new Reply(status, "");
            try (var stream = connection.getInputStream()) {
                var bytes = stream.readNBytes(limit + 1);
                if (bytes.length > limit) throw new TooLarge();
                return new Reply(status, new String(bytes, StandardCharsets.UTF_8));
            }
        } finally {
            connection.disconnect();
        }
    }

    private Http() {}
}
