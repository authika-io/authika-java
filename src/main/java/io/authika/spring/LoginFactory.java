package io.authika.spring;

import io.authika.KeyCache;
import io.authika.Login;

/** Starts logins for the configured realm. Safe for use as a singleton, unlike the logins. */
public final class LoginFactory {
    private final String issuer;
    private final String audience;
    private final KeyCache keys;

    LoginFactory(AuthikaProperties properties, KeyCache keys) {
        issuer = properties.issuer();
        audience = properties.realm() + "-web";
        this.keys = keys;
    }

    /** Return a one-use login. Keep it with the pending browser transaction that holds the nonce. */
    public Login begin(String nonce) {
        return new Login(issuer, audience, nonce, keys);
    }
}
