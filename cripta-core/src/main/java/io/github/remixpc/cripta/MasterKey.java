package io.github.remixpc.cripta;

import com.google.crypto.tink.Aead;
import com.google.crypto.tink.InsecureSecretKeyAccess;
import com.google.crypto.tink.KeysetHandle;
import com.google.crypto.tink.RegistryConfiguration;
import com.google.crypto.tink.aead.AeadConfig;
import com.google.crypto.tink.aead.AesGcmKey;
import com.google.crypto.tink.aead.AesGcmParameters;
import com.google.crypto.tink.util.SecretBytes;

import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Base64;

/**
 * The key-encryption key (KEK) that protects the data keysets at rest.
 * Locally it is 32 random bytes in Base64 (e.g. {@code openssl rand -base64 32}) kept in {@code CRIPTA_MASTER_KEY}.
 * In production it should come from a KMS instead.
 */
public final class MasterKey {
    private MasterKey() {
    }

    /** Builds an AES-256-GCM {@link Aead} from a Base64-encoded 32-byte key. */
    public static Aead fromBase64(String base64Key) {
        if (base64Key == null || base64Key.isBlank()) {
            throw new CriptaException("Master key is empty");
        }
        byte[] raw;
        try {
            raw = Base64.getDecoder().decode(base64Key.trim());
        } catch (IllegalArgumentException e) {
            throw new CriptaException("Master key is not valid Base64");
        }
        if (raw.length != 32) {
            throw new CriptaException("Master key must be 32 bytes (got " + raw.length + ")");
        }
        try {
            AeadConfig.register();
            AesGcmParameters params = AesGcmParameters.builder()
                    .setKeySizeBytes(32).setIvSizeBytes(12).setTagSizeBytes(16)
                    .setVariant(AesGcmParameters.Variant.NO_PREFIX)
                    .build();
            AesGcmKey key = AesGcmKey.builder()
                    .setParameters(params)
                    .setKeyBytes(SecretBytes.copyFrom(raw, InsecureSecretKeyAccess.get()))
                    .build();
            KeysetHandle handle = KeysetHandle.newBuilder()
                    .addEntry(KeysetHandle.importKey(key).withRandomId().makePrimary())
                    .build();
            return handle.getPrimitive(RegistryConfiguration.get(), Aead.class);
        } catch (GeneralSecurityException e) {
            throw new CriptaException("Could not build master key", e);
        } finally {
            java.util.Arrays.fill(raw, (byte) 0);
        }
    }

    /**
     * A master key held by a KMS, e.g. {@code aws-kms://arn:aws:kms:...}, {@code gcp-kms://projects/...} or
     * {@code vault-transit://cripta}. The matching {@code cripta-kms-*} module must be on the classpath.
     */
    public static Aead fromKms(String keyUri) {
        for (KmsProvider provider : java.util.ServiceLoader.load(KmsProvider.class)) {
            if (provider.supports(keyUri)) {
                return provider.aead(keyUri);
            }
        }
        throw new CriptaException("No KMS module supports " + keyUri.replaceAll("//.*", "//...")
                + ". Add cripta-kms-aws, cripta-kms-gcp or cripta-kms-vault.");
    }

    /** Generates a new random master key, Base64-encoded. */
    public static String generateBase64() {
        byte[] raw = new byte[32];
        new SecureRandom().nextBytes(raw);
        return Base64.getEncoder().encodeToString(raw);
    }
}
