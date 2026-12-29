package io.github.remixpc.cripta;

import com.google.crypto.tink.Aead;

/**
 * A key management service that holds the master key. Implementations are found through {@link java.util.ServiceLoader}
 * by adding a module: {@code cripta-kms-aws} ({@code aws-kms://}), {@code cripta-kms-gcp} ({@code gcp-kms://}),
 * {@code cripta-kms-vault} ({@code vault-transit://}).
 */
public interface KmsProvider {
    boolean supports(String keyUri);

    /** Require TLS outside local development. Never echo an endpoint which may carry credentials. */
    static void requireSecureEndpoint(java.net.URI endpoint) {
        String host = endpoint.getHost();
        if (host == null || endpoint.getRawUserInfo() != null || endpoint.getRawQuery() != null
                || endpoint.getRawFragment() != null) {
            throw new CriptaException("Invalid KMS endpoint");
        }
        if ("https".equalsIgnoreCase(endpoint.getScheme())) return;
        if ("http".equalsIgnoreCase(endpoint.getScheme()) && ("localhost".equalsIgnoreCase(host)
                || host.matches("127(\\.\\d{1,3}){3}") || "[::1]".equals(host))) return;
        throw new CriptaException("KMS endpoint requires https outside loopback");
    }

    /** An Aead whose key never leaves the KMS. */
    Aead aead(String keyUri);
}
