package io.github.remixpc.cripta;

import com.google.crypto.tink.KeysetHandle;

/**
 * Supplies one Tink keyset per {@link Purpose}. Implementations: {@link StaticKeyProvider}, {@link EnvKeyProvider}.
 * A KMS-backed implementation can be plugged in later without touching callers.
 */
@FunctionalInterface
public interface KeyProvider {
    /**
     * @throws CriptaException if no keyset is configured for the purpose
     */
    KeysetHandle keyset(Purpose purpose);
}
