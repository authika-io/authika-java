package io.authika;

import java.util.Arrays;
import java.util.Set;
import java.util.regex.Pattern;

/** What the issuer says about an access token. An inactive one has no client ID and no scopes. */
public record Inspection(boolean active, String clientId, Set<String> scopes) {
    private static final Pattern SCOPES = Pattern.compile("[!#-\\[\\]-~]+( [!#-\\[\\]-~]+)*");

    static final Inspection INACTIVE = new Inspection(false, null, Set.of());

    /** Copies the scopes. */
    public Inspection {
        scopes = Set.copyOf(scopes);
    }

    /** Split a list of scopes, or return null when it is malformed. */
    static Set<String> split(Object value) {
        return value instanceof String text && text.length() <= 1024 && SCOPES.matcher(text).matches()
            ? Set.copyOf(Arrays.asList(text.split(" "))) : null;
    }
}
