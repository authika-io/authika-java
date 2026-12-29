package io.authika;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionStage;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.Flow;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

/** Requests with one deadline each, without redirects, proxies or caching. */
final class Http {
    private static final Duration LONGEST = Duration.ofSeconds(10);
    private static final HttpClient CLIENT = HttpClient.newBuilder().version(HttpClient.Version.HTTP_1_1)
        .followRedirects(HttpClient.Redirect.NEVER).proxy(HttpClient.Builder.NO_PROXY).build();

    /** The body is null when it exceeds the limit. */
    record Reply(int status, String body) {}

    static Duration timeout(Duration value) {
        if (value == null || value.isNegative() || value.toMillis() < 1 || value.compareTo(LONGEST) > 0) {
            throw new IllegalArgumentException("Invalid timeout");
        }
        return value;
    }

    static Reply send(URI endpoint, String authorization, String form, int limit, Duration timeout) throws IOException {
        var request = HttpRequest.newBuilder(endpoint);
        if (authorization != null) request.header("Authorization", authorization);
        if (form != null) {
            request.header("Content-Type", "application/x-www-form-urlencoded")
                .POST(HttpRequest.BodyPublishers.ofString(form));
        }
        var pending = CLIENT.sendAsync(request.build(), answer -> new Body(limit));
        try {
            // Unlike HttpRequest.timeout, this limit includes reading the body.
            var reply = pending.get(timeout.toMillis(), TimeUnit.MILLISECONDS);
            return new Reply(reply.statusCode(), reply.body());
        } catch (InterruptedException interrupted) {
            pending.cancel(true);
            Thread.currentThread().interrupt();
            throw new IOException("Request interrupted");
        } catch (ExecutionException | TimeoutException outage) {
            pending.cancel(true);
            throw new IOException("Request failed");
        }
    }

    /** Collects a body and stops the transfer when it exceeds the limit. */
    private static final class Body implements HttpResponse.BodySubscriber<String> {
        private final int limit;
        private final ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        private final CompletableFuture<String> result = new CompletableFuture<>();
        private Flow.Subscription subscription;

        private Body(int limit) {
            this.limit = limit;
        }

        @Override
        public CompletionStage<String> getBody() {
            return result;
        }

        @Override
        public void onSubscribe(Flow.Subscription subscription) {
            this.subscription = subscription;
            subscription.request(Long.MAX_VALUE);
        }

        @Override
        public void onNext(List<ByteBuffer> chunks) {
            for (var chunk : chunks) {
                if (result.isDone()) return;
                if (bytes.size() + chunk.remaining() > limit) {
                    result.complete(null);
                    subscription.cancel();
                    return;
                }
                var part = new byte[chunk.remaining()];
                chunk.get(part);
                bytes.writeBytes(part);
            }
        }

        @Override
        public void onError(Throwable failure) {
            result.completeExceptionally(failure);
        }

        @Override
        public void onComplete() {
            result.complete(bytes.toString(StandardCharsets.UTF_8));
        }
    }

    private Http() {}
}
