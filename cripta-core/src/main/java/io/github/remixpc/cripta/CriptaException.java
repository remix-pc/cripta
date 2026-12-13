package io.github.remixpc.cripta;

/**
 * Thrown when a cryptographic operation or key loading fails.
 * Messages never contain plaintext, ciphertext or key material.
 */
public class CriptaException extends RuntimeException {
    public CriptaException(String message) {
        super(message);
    }

    public CriptaException(String message, Throwable cause) {
        super(message, cause);
    }
}
