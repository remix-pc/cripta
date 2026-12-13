package io.github.remixpc.cripta.kms;

import com.google.crypto.tink.Aead;
import com.google.crypto.tink.integration.gcpkms.GcpKmsClient;
import io.github.remixpc.cripta.CriptaException;
import io.github.remixpc.cripta.KmsProvider;

import java.security.GeneralSecurityException;

/**
 * {@code gcp-kms://projects/<p>/locations/<l>/keyRings/<r>/cryptoKeys/<k>}. Credentials come from Application
 * Default Credentials (GOOGLE_APPLICATION_CREDENTIALS, gcloud login or the workload's service account).
 */
public final class GcpKmsProvider implements KmsProvider {
    @Override
    public boolean supports(String keyUri) {
        return keyUri != null && keyUri.startsWith(GcpKmsClient.PREFIX);
    }

    @Override
    public Aead aead(String keyUri) {
        if (!keyUri.matches("gcp-kms://projects/[^/]+/locations/[^/]+/keyRings/[^/]+/cryptoKeys/[^/]+")) {
            throw new CriptaException("Invalid GCP KMS key URI; expected "
                    + "gcp-kms://projects/<p>/locations/<l>/keyRings/<r>/cryptoKeys/<k>");
        }
        try {
            return new GcpKmsClient(keyUri).withDefaultCredentials().getAead(keyUri);
        } catch (GeneralSecurityException e) {
            throw new CriptaException("Could not use GCP KMS key", e);
        }
    }
}
