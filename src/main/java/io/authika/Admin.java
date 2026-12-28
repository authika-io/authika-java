package io.authika;

import com.nimbusds.jose.util.JSONObjectUtils;
import java.io.IOException;
import java.net.URI;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.*;
import java.util.function.Consumer;
import java.util.regex.Pattern;

/**
 * One realm and one of its service credentials. No call can select another realm.
 *
 * <p>Only reads and listings are retried. A write that fails as unavailable may have been
 * applied, so read the record before trying again. Instances are safe for concurrent use.
 */
public final class Admin {
    private static final int ATTEMPTS = 3;
    private static final Pattern SLUG = Pattern.compile(AdminContract.SLUG);
    private static final Pattern REVISION = Pattern.compile(AdminContract.REVISION);
    private static final Pattern CREDENTIAL = Pattern.compile("[a-z0-9-]+:[A-Za-z0-9_-]{43}");

    /**
     * A failed operation without any request data. The code is one of invalid, unauthorized,
     * denied, not_found, conflict, unavailable or invalid_response.
     */
    public static final class Failure extends Exception {
        private final String code;

        private Failure(String code) {
            super("Admin request failed: " + code);
            this.code = code;
        }

        public String code() {
            return code;
        }
    }

    /** A failure while iterating over {@link Records#all}. The cause is the actual failure. */
    public static final class UncheckedFailure extends RuntimeException {
        private UncheckedFailure(Failure cause) {
            super(cause);
        }

        public String code() {
            return ((Failure) getCause()).code();
        }
    }

    /** The state of a user or client. The version guards the next change. */
    public record Entry(String id, String label, boolean enabled, String version) {}

    /** Records in ID order. The next cursor is null on the last page. */
    public record Page(List<Entry> items, String next) {}

    @FunctionalInterface
    interface Transport {
        Http.Reply send(String form) throws IOException;
    }

    private final String realm;
    private final String credential;
    private final Transport transport;
    private final long backoffMillis;

    /** Accept a realm credential. Least privilege excludes the platform operator. */
    public Admin(String realm, String credential) throws Failure {
        this(realm, credential, Duration.ofSeconds(3), Duration.ofMillis(100));
    }

    /**
     * Set the limit for a whole request, at most ten seconds, and the wait before the second
     * attempt of a read, at most one second. It doubles before the third.
     */
    public Admin(String realm, String credential, Duration timeout, Duration retryDelay) throws Failure {
        this(realm, credential, transport(timeout), millis(retryDelay));
    }

    Admin(String realm, String credential, Transport transport, long backoffMillis) throws Failure {
        check(matches(SLUG, realm) && matches(CREDENTIAL, credential) && credential.startsWith(realm + "-"), "invalid");
        this.realm = realm;
        this.credential = credential;
        this.transport = transport;
        this.backoffMillis = backoffMillis;
    }

    public Records users() {
        return new Records("user");
    }

    public Records clients() {
        return new Records("client");
    }

    /** Users or clients of the realm. */
    public final class Records {
        private final String kind;

        private Records(String kind) {
            this.kind = kind;
        }

        public Entry read(String id) throws Failure {
            return change("read", id, Map.of());
        }

        public Entry create(String id, String label) throws Failure {
            return change("create", id, labelled(label));
        }

        public Entry update(String id, String label, String version) throws Failure {
            var fields = new HashMap<>(labelled(label));
            fields.putAll(versioned(version));
            return change("update", id, fields);
        }

        public Entry disable(String id, String version) throws Failure {
            return change("disable", id, versioned(version));
        }

        public Entry enable(String id, String version) throws Failure {
            return change("enable", id, versioned(version));
        }

        public void delete(String id, String version) throws Failure {
            check(call(kind, "delete", identified(id, versioned(version))).strip().equals("null"), "invalid_response");
        }

        /** Return up to limit records with an ID after the cursor. A null cursor starts over. */
        public Page list(int limit, String cursor) throws Failure {
            check(limit >= 1 && limit <= AdminContract.MAX_PAGE && (cursor == null || matches(SLUG, cursor)), "invalid");
            var fields = new HashMap<>(Map.of("limit", String.valueOf(limit)));
            if (cursor != null) fields.put("cursor", cursor);
            var page = parse(call(kind, "list", fields));
            check(page.get("items") instanceof List<?> && page.containsKey("next"), "invalid_response");
            var values = (List<?>) page.get("items");
            check(values.size() <= limit, "invalid_response");
            var items = new ArrayList<Entry>();
            var last = cursor == null ? "" : cursor;
            for (var value : values) {
                check(value instanceof Map<?, ?>, "invalid_response");
                var item = (Map<?, ?>) value;
                // Strictly increasing IDs guarantee that paging terminates.
                check(matches(SLUG, item.get("id")) && ((String) item.get("id")).compareTo(last) > 0, "invalid_response");
                last = (String) item.get("id");
                items.add(entry(last, item));
            }
            var next = page.get("next");
            check(next == null || (!items.isEmpty() && last.equals(next)), "invalid_response");
            return new Page(List.copyOf(items), (String) next);
        }

        /** Return up to 100 records with an ID after the cursor. A null cursor starts over. */
        public Page list(String cursor) throws Failure {
            return list(AdminContract.MAX_PAGE, cursor);
        }

        /**
         * Iterate over every record. Pages of 100 are loaded only when needed, so stopping early
         * saves requests. A failed page throws {@link UncheckedFailure}.
         */
        public Iterable<Entry> all() {
            return () -> new Iterator<>() {
                private Iterator<Entry> page = Collections.emptyIterator();
                private String cursor;
                private boolean complete;

                @Override
                public boolean hasNext() {
                    while (!page.hasNext() && !complete) {
                        try {
                            var next = list(cursor);
                            page = next.items().iterator();
                            cursor = next.next();
                            complete = cursor == null;
                        } catch (Failure failure) {
                            throw new UncheckedFailure(failure);
                        }
                    }
                    return page.hasNext();
                }

                @Override
                public Entry next() {
                    if (!hasNext()) throw new NoSuchElementException();
                    return page.next();
                }
            };
        }

        /** Visit every record, one page of 100 at a time. */
        public void each(Consumer<Entry> visit) throws Failure {
            each(AdminContract.MAX_PAGE, visit);
        }

        /** Visit every record, one page at a time. */
        public void each(int limit, Consumer<Entry> visit) throws Failure {
            String cursor = null;
            do {
                var page = list(limit, cursor);
                page.items().forEach(visit);
                cursor = page.next();
            } while (cursor != null);
        }

        private Entry change(String operation, String id, Map<String, String> fields) throws Failure {
            return entry(id, parse(call(kind, operation, identified(id, fields))));
        }
    }

    private static Map<String, String> labelled(String label) throws Failure {
        check(matches(SLUG, label), "invalid");
        return Map.of("label", label);
    }

    private static Map<String, String> versioned(String version) throws Failure {
        check(matches(REVISION, version), "invalid");
        return Map.of("version", version);
    }

    private static Map<String, String> identified(String id, Map<String, String> fields) throws Failure {
        check(matches(SLUG, id), "invalid");
        var result = new HashMap<>(fields);
        result.put("id", id);
        return result;
    }

    private static Entry entry(String id, Map<?, ?> value) throws Failure {
        check(matches(SLUG, value.get("label")) && value.get("enabled") instanceof Boolean
            && matches(REVISION, value.get("version")), "invalid_response");
        return new Entry(id, (String) value.get("label"), (Boolean) value.get("enabled"), (String) value.get("version"));
    }

    private static Map<String, Object> parse(String body) throws Failure {
        try {
            return Objects.requireNonNull(JSONObjectUtils.parse(body));
        } catch (Exception invalid) {
            throw new Failure("invalid_response");
        }
    }

    private static boolean matches(Pattern pattern, Object value) {
        return value instanceof String text && pattern.matcher(text).matches();
    }

    private static void check(boolean condition, String code) throws Failure {
        if (!condition) throw new Failure(code);
    }

    private String call(String kind, String operation, Map<String, String> fields) throws Failure {
        var form = new TreeMap<>(fields);
        form.putAll(Map.of("credential", credential, "realm", realm, "kind", kind, "operation", operation));
        var encoded = new StringJoiner("&");
        form.forEach((name, value) -> encoded.add(name + "=" + URLEncoder.encode(value, StandardCharsets.UTF_8)));
        int attempts = AdminContract.RETRYABLE.contains(operation) ? ATTEMPTS : 1;
        for (int attempt = 1; ; attempt++) {
            String code;
            try {
                var reply = transport.send(encoded.toString());
                if (reply.status() == 200 && reply.body() != null) return reply.body();
                code = AdminContract.ERRORS.getOrDefault(reply.status(), "invalid_response");
            } catch (IOException outage) {
                code = "unavailable";
            }
            if (!code.equals("unavailable") || attempt == attempts) throw new Failure(code);
            try {
                Thread.sleep(backoffMillis << (attempt - 1));
            } catch (InterruptedException interrupted) {
                Thread.currentThread().interrupt();
                throw new Failure("unavailable");
            }
        }
    }

    private static Transport transport(Duration timeout) {
        var limit = Http.timeout(timeout);
        return form -> Http.send(URI.create(AdminContract.ENDPOINT), null, form, 65536, limit);
    }

    private static long millis(Duration delay) {
        if (delay == null || delay.isNegative() || delay.compareTo(Duration.ofSeconds(1)) > 0) {
            throw new IllegalArgumentException("Invalid retry delay");
        }
        return delay.toMillis();
    }
}
