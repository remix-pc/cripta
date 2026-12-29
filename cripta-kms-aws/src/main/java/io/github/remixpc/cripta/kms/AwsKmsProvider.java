package io.github.remixpc.cripta.kms;

import com.google.crypto.tink.Aead;
import com.google.crypto.tink.integration.awskms.AwsKmsClient;
import io.github.remixpc.cripta.CriptaException;
import io.github.remixpc.cripta.KmsProvider;
import software.amazon.awssdk.regions.Region;
import software.amazon.awssdk.services.kms.KmsClient;

import java.net.URI;
import java.security.GeneralSecurityException;

/**
 * {@code aws-kms://arn:aws:kms:<region>:<account>:key/<id>}. Credentials come from the default AWS chain
 * (environment, profile, instance or pod role). {@code CRIPTA_AWS_KMS_ENDPOINT} (env or system property) overrides
 * the endpoint, e.g. for a VPC endpoint or LocalStack.
 */
public final class AwsKmsProvider implements KmsProvider {
    @Override
    public boolean supports(String keyUri) {
        return keyUri != null && keyUri.startsWith(AwsKmsClient.PREFIX);
    }

    @Override
    public Aead aead(String keyUri) {
        String arn = keyUri.substring(AwsKmsClient.PREFIX.length());
        String[] parts = arn.split(":");
        if (parts.length < 6 || !"kms".equals(parts[2])) {
            throw new CriptaException("Invalid AWS KMS key URI; expected aws-kms://arn:aws:kms:<region>:<account>:key/<id>");
        }
        var builder = KmsClient.builder().region(Region.of(parts[3]));
        String endpoint = System.getProperty("CRIPTA_AWS_KMS_ENDPOINT", System.getenv("CRIPTA_AWS_KMS_ENDPOINT"));
        if (endpoint != null && !endpoint.isBlank()) {
            try {
                URI target = URI.create(endpoint);
                KmsProvider.requireSecureEndpoint(target);
                builder.endpointOverride(target);
            } catch (IllegalArgumentException ignored) {
                throw new CriptaException("Invalid AWS KMS endpoint");
            }
        }
        try {
            return new AwsKmsClient(keyUri).withAwsKms(builder.build()).getAead(keyUri);
        } catch (GeneralSecurityException e) {
            throw new CriptaException("Could not use AWS KMS key", e);
        }
    }
}
