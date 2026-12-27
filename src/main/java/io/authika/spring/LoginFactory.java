package io.authika.spring;

import io.authika.KeyCache;
import io.authika.Login;

/** Starts logins for one realm. Safe for use as a singleton, unlike the logins. */
public final class LoginFactory {
    private final String issuer;
    private final String audience;
    private final KeyCache keys;

    /** The cache must belong to the same realm. */
    public LoginFactory(String realm, KeyCache keys) {
        issuer = AuthikaProperties.issuer(realm);
        audience = realm + "-web";
        this.keys = keys;
    }

    /** Return a one-use login. Keep it with the pending browser transaction that holds the nonce. */
    public Login begin(String nonce) {
        return new Login(issuer, audience, nonce, keys);
    }
}
