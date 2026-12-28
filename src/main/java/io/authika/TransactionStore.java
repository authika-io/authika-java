package io.authika;

import java.io.Serializable;
import java.time.Duration;

/** Keeps pending sign-ins between two requests. Several processes need a shared store. */
public interface TransactionStore {
    /** A started sign-in. Treat it as a secret. */
    record Pending(String state, String nonce, String verifier) implements Serializable {
        @Override
        public String toString() {
            return "Pending[]";
        }
    }

    /** Keep the value for the given time. */
    void put(String key, Pending value, Duration lifetime);

    /** Return and remove the value in one atomic step, or return null when it is missing or expired. */
    Pending take(String key);
}
