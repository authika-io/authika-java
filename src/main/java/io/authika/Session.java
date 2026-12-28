package io.authika;

import java.io.Serializable;
import java.util.concurrent.locks.ReentrantLock;

/**
 * A signed-in person.
 *
 * <p>Threads can share it. Calls that reach the issuer block for at most the timeout per request.
 */
public final class Session {
    /** Plain data for a server-side session store. Protect it like a password. */
    public record Saved(String issuer, String audience, String subject, String idToken, String accessToken,
            String refreshToken) implements Serializable {
        @Override
        public String toString() {
            return "Saved[issuer=" + issuer + ", subject=" + subject + "]";
        }
    }

    private final SignIn signIn;
    private final Identity identity;
    private final String idToken;
    // Held during a request, so that simultaneous callers wait for its result.
    private final ReentrantLock turn = new ReentrantLock();
    private volatile SignIn.Tokens tokens;
    private volatile boolean ended;

    Session(SignIn signIn, Identity identity, SignIn.Tokens tokens) {
        this.signIn = signIn;
        this.identity = identity;
        this.tokens = tokens;
        idToken = tokens.id();
    }

    /** The verified person. */
    public Identity identity() {
        return identity;
    }

    /** The current access token, or null after the session ended. */
    public String accessToken() {
        var current = tokens;
        return ended ? null : current.access();
    }

    /**
     * Return a new access token. Simultaneous callers share one request.
     *
     * <p>Any failure ends the session, because the issuer may have used up the token. Save the
     * session again afterwards.
     */
    public String refresh() throws Login.Rejected, Login.Unavailable {
        var seen = tokens;
        turn.lock();
        try {
            if (ended) throw new Login.Rejected();
            if (tokens != seen) return tokens.access();
            boolean renewed = false;
            try {
                tokens = signIn.refresh(seen.refresh());
                renewed = true;
            } finally {
                if (!renewed) ended = true;
            }
            // A sign-out may have started meanwhile. It revokes the new token next.
            if (ended) throw new Login.Rejected();
            return tokens.access();
        } finally {
            turn.unlock();
        }
    }

    /**
     * End local access at once, then the session at the issuer. A second call does nothing.
     *
     * @throws Login.Unavailable when the issuer did not confirm it
     */
    public void signOut() throws Login.Rejected, Login.Unavailable {
        synchronized (this) {
            if (ended) return;
            ended = true;
        }
        turn.lock();
        try {
            signIn.revoke(tokens.refresh());
        } finally {
            turn.unlock();
        }
    }

    /** Address that also ends the browser session at the issuer. */
    public String signOutUrl() throws Login.Unavailable {
        return signIn.signOutUrl(idToken, null);
    }

    /** Like {@link #signOutUrl()}, and return to this registered address. */
    public String signOutUrl(String returnTo) throws Login.Unavailable {
        if (returnTo == null) throw new IllegalArgumentException("Invalid redirect URI");
        return signIn.signOutUrl(idToken, returnTo);
    }

    /** Data to continue later with {@link SignIn#resume}. */
    public Saved save() throws Login.Rejected {
        var current = tokens;
        if (ended) throw new Login.Rejected();
        return new Saved(identity.issuer(), signIn.audience(), identity.subject(), idToken, current.access(),
            current.refresh());
    }
}
