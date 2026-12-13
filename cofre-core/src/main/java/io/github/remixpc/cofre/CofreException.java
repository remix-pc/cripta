package io.github.remixpc.cofre;

/**
 * Thrown when a cryptographic operation or key loading fails.
 * Messages never contain plaintext, ciphertext or key material.
 */
public class CofreException extends RuntimeException {
    public CofreException(String message) {
        super(message);
    }

    public CofreException(String message, Throwable cause) {
        super(message, cause);
    }
}
