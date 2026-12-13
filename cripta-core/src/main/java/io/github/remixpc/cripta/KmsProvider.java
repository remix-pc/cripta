package io.github.remixpc.cripta;

import com.google.crypto.tink.Aead;

/**
 * A key management service that holds the master key. Implementations are found through {@link java.util.ServiceLoader}
 * by adding a module: {@code cripta-kms-aws} ({@code aws-kms://}), {@code cripta-kms-gcp} ({@code gcp-kms://}),
 * {@code cripta-kms-vault} ({@code vault-transit://}).
 */
public interface KmsProvider {
    boolean supports(String keyUri);

    /** An Aead whose key never leaves the KMS. */
    Aead aead(String keyUri);
}
