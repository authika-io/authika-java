package io.authika;

import java.io.IOException;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.concurrent.Callable;

/** Scope, paging, denial and retry checks for the admin client. */
final class AdminChecks {
    private static final String SECRET = "s".repeat(43);
    private static final String CREDENTIAL = "east-admin:" + SECRET;
    private static final String VERSION = "00000000-0000-4000-8000-000000000001";
    private static final String FIELDS = "\"label\":\"demo\",\"enabled\":true,\"version\":\"" + VERSION + "\"}";
    private static final String RECORD = "{" + FIELDS;

    private final List<Map<String, String>> forms = new ArrayList<>();
    private final Deque<Object> replies;
    private final Admin admin;

    /** Answer with bodies, statuses or exceptions in order and repeat the last. */
    private AdminChecks(Object... replies) throws Exception {
        this.replies = new ArrayDeque<>(List.of(replies));
        admin = new Admin("east", CREDENTIAL, this::send, 0);
    }

    private Admin.Reply send(String form) throws IOException {
        var fields = new TreeMap<String, String>();
        for (var pair : form.split("&")) {
            var parts = pair.split("=", 2);
            if (fields.put(parts[0], URLDecoder.decode(parts[1], StandardCharsets.UTF_8)) != null) {
                throw new AssertionError("Duplicate field");
            }
        }
        forms.add(fields);
        var reply = replies.size() > 1 ? replies.pop() : replies.peek();
        if (reply instanceof IOException failure) throw failure;
        return reply instanceof Integer status ? new Admin.Reply(status, SECRET) : new Admin.Reply(200, (String) reply);
    }

    private static void equal(Object actual, Object expected) {
        if (!Objects.equals(actual, expected)) throw new AssertionError("Expected " + expected + ", got " + actual);
    }

    private static void fails(String code, Callable<?> attempt) throws Exception {
        try {
            attempt.call();
        } catch (Admin.Failure failure) {
            equal(failure.code(), code);
            if (failure.getCause() != null || failure.toString().contains(SECRET)) throw new AssertionError();
            return;
        }
        throw new AssertionError("Expected " + code);
    }

    private static String page(String next, String... ids) {
        var items = Arrays.stream(ids).map(id -> "{\"id\":\"" + id + "\"," + FIELDS).toList();
        return "{\"items\":[" + String.join(",", items) + "],\"next\":" + next + "}";
    }

    private static Map<String, String> form(String... extra) {
        var fields = new TreeMap<>(Map.of("credential", CREDENTIAL, "realm", "east", "kind", "user", "id", "alice"));
        for (int i = 0; i < extra.length; i += 2) fields.put(extra[i], extra[i + 1]);
        return fields;
    }

    static void run() throws Exception {
        var checks = new AdminChecks("{\"note\":\"ignored\"," + FIELDS, RECORD, RECORD, RECORD, RECORD, "null");
        var users = checks.admin.users();
        equal(users.read("alice"), new Admin.Entry("alice", "demo", true, VERSION));
        users.create("alice", "demo");
        users.update("alice", "demo", VERSION);
        users.disable("alice", VERSION);
        users.enable("alice", VERSION);
        users.delete("alice", VERSION);
        equal(checks.forms, List.of(form("operation", "read"), form("operation", "create", "label", "demo"),
            form("operation", "update", "label", "demo", "version", VERSION),
            form("operation", "disable", "version", VERSION), form("operation", "enable", "version", VERSION),
            form("operation", "delete", "version", VERSION)));

        var paging = new AdminChecks(page("\"b\"", "a", "b"), page("null", "c"));
        var ids = new ArrayList<String>();
        paging.admin.clients().each(2, entry -> ids.add(entry.id()));
        equal(ids, List.of("a", "b", "c"));
        equal(paging.forms.get(0).get("cursor"), null);
        equal(paging.forms.get(1).get("cursor"), "b");
        equal(paging.forms.get(1).get("limit"), "2");
        equal(paging.forms.get(1).get("kind"), "client");
        for (var invalid : List.of(page("null", "b", "a"), page("\"z\"", "a"), page("\"a\""), page("1", "a"),
                page("null", "a", "b", "c"), "{\"items\":[]}", "{\"next\":null}", "null", "[]", "{",
                "{\"items\":[{\"id\":\"a\"}],\"next\":null}", "{\"items\":[null],\"next\":null}")) {
            fails("invalid_response", () -> new AdminChecks(invalid).admin.users().list(2, null));
        }
        fails("invalid_response", () -> new AdminChecks(page("\"a\"", "a")).admin.users().list(2, "a"));

        for (var entry : AdminContract.ERRORS.entrySet()) {
            if (entry.getValue().equals("unavailable")) continue;
            var denied = new AdminChecks(entry.getKey());
            fails(entry.getValue(), () -> denied.admin.users().read("alice"));
            equal(denied.forms.size(), 1);
        }
        fails("invalid_response", () -> new AdminChecks(302).admin.users().read("alice"));

        var recovered = new AdminChecks(503, new IOException(SECRET), RECORD);
        recovered.admin.users().read("alice");
        equal(recovered.forms.size(), 3);
        for (Object outage : List.of(503, new IOException(SECRET))) {
            var bounded = new AdminChecks(outage);
            fails("unavailable", () -> bounded.admin.users().list(1, null));
            equal(bounded.forms.size(), 3);
            var write = new AdminChecks(outage);
            fails("unavailable", () -> write.admin.users().create("alice", "demo"));
            equal(write.forms.size(), 1);
        }

        for (var pair : new String[][] {{"east", "west-admin:" + SECRET}, {"east", "platform:" + SECRET},
                {"east", SECRET}, {"east", CREDENTIAL + "\n"}, {"East", CREDENTIAL}, {"west", CREDENTIAL},
                {null, CREDENTIAL}, {"east", null}}) {
            fails("invalid", () -> new Admin(pair[0], pair[1]));
        }
        var local = new AdminChecks(RECORD);
        var records = local.admin.users();
        for (Callable<?> attempt : List.<Callable<?>>of(() -> records.read("../east"), () -> records.read(null),
                () -> records.read("alice\n"), () -> records.create("alice", "Not"),
                () -> { records.delete("alice", "stale"); return null; }, () -> records.list(101, null),
                () -> records.list(0, null), () -> records.list(1, ""))) {
            fails("invalid", attempt);
        }
        equal(local.forms.size(), 0);
        if ((local.admin + " " + records).contains(SECRET)) throw new AssertionError();
        System.out.println("Java admin client checks passed");
    }
}
