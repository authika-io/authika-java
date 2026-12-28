package io.authika;

import java.util.concurrent.atomic.AtomicBoolean;

/**
 * One pending sign-in from {@link Client#login}. Bind it to the server's pending transaction.
 *
 * <p>It allows one attempt, also under concurrent callbacks.
 */
public final class Login {
    /** The sign-in or session is invalid. */
    public static final class Rejected extends Exception {
        Rejected() { super("Login rejected"); }
    }

    /** The issuer gave no usable answer, or lookups are cooling down. */
    public static final class Unavailable extends Exception {
        Unavailable() { super("Issuer unavailable"); }
    }

    private final Client client;
    private final String nonce;
    private final AtomicBoolean consumed = new AtomicBoolean();

    Login(Client client, String nonce) {
        this.client = client;
        this.nonce = nonce;
    }

    /** Consume the transaction even on failure, check the ID token and then the session. */
    public Identity verify(String idToken, String accessToken) throws Rejected, Unavailable {
        if (!consumed.compareAndSet(false, true)) throw new Rejected();
        var identity = client.check(idToken, nonce);
        if (!identity.equals(client.userInfo(accessToken))) throw new Rejected();
        return identity;
    }
}
