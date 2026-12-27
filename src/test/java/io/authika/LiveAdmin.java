package io.authika;

import com.nimbusds.jose.util.JSONObjectUtils;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.Callable;

/** Reads {realm, admin, viewer, foreign} from the Authika test runner on stdin. */
public final class LiveAdmin {
    private static void refused(String code, Callable<?> attempt) throws Exception {
        try {
            attempt.call();
        } catch (Admin.Failure failure) {
            if (failure.code().equals(code)) return;
        }
        throw new IllegalStateException("Expected " + code);
    }

    public static void main(String[] args) throws Exception {
        var in = JSONObjectUtils.parse(new String(System.in.readNBytes(4096), StandardCharsets.UTF_8));
        var realm = (String) in.get("realm");
        refused("invalid", () -> new Admin(realm, (String) in.get("foreign")));
        var users = new Admin(realm, (String) in.get("admin")).users();
        var reader = new Admin(realm, (String) in.get("viewer")).users();
        var names = List.of("java-a", "java-b", "java-c");
        for (var name : names) users.create(name, "demo");
        var seen = new ArrayList<String>();
        reader.each(2, entry -> { if (entry.id().startsWith("java-")) seen.add(entry.id()); });
        if (!seen.equals(names)) throw new IllegalStateException("Unexpected listing");
        var version = reader.read("java-a").version();
        refused("denied", () -> reader.update("java-a", "other", version));
        var updated = users.update("java-a", "other", version);
        refused("conflict", () -> users.disable("java-a", version));
        var disabled = users.disable("java-a", updated.version());
        var enabled = users.enable("java-a", disabled.version());
        if (disabled.enabled() || !enabled.enabled()) throw new IllegalStateException("Unexpected state");
        users.delete("java-a", enabled.version());
        refused("not_found", () -> users.read("java-a"));
        System.out.println("Java admin lifecycle, paging, denial and conflict passed");
    }
}
