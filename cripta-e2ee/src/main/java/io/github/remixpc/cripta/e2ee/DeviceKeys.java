package io.github.remixpc.cripta.e2ee;

import com.google.crypto.tink.Aead;
import com.google.crypto.tink.KeysetHandle;
import com.google.crypto.tink.TinkJsonProtoKeysetFormat;
import com.google.crypto.tink.hybrid.HybridConfig;
import com.google.crypto.tink.hybrid.PredefinedHybridParameters;
import com.google.crypto.tink.signature.PredefinedSignatureParameters;
import com.google.crypto.tink.signature.SignatureConfig;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.util.UUID;

/** Generate and wrap at the endpoint. The relay must never have permission to unwrap. */
public enum DeviceKeys {
    SIGNING, DECRYPTION;

    public KeysetHandle generate() throws GeneralSecurityException {
        register();
        return switch (this) {
            case SIGNING -> KeysetHandle.generateNew(PredefinedSignatureParameters.ED25519);
            case DECRYPTION -> KeysetHandle.generateNew(
                    PredefinedHybridParameters.HPKE_X25519_HKDF_SHA256_AES_128_GCM);
        };
    }

    public String wrap(UUID device, KeysetHandle key, Aead master) throws GeneralSecurityException {
        try {
            key.getPublicKeysetHandle();
            return TinkJsonProtoKeysetFormat.serializeEncryptedKeyset(key, master, context(device));
        } catch (GeneralSecurityException | RuntimeException ignored) {
            throw new GeneralSecurityException("Device key wrapping failed");
        }
    }

    public KeysetHandle unwrap(UUID device, String wrapped, Aead master) throws GeneralSecurityException {
        register();
        try {
            return TinkJsonProtoKeysetFormat.parseEncryptedKeyset(wrapped, master, context(device));
        } catch (GeneralSecurityException | RuntimeException ignored) {
            throw new GeneralSecurityException("Device key unavailable");
        }
    }

    private byte[] context(UUID device) {
        return ("cripta:e2ee:v1:" + name() + ":" + device.toString()).getBytes(StandardCharsets.US_ASCII);
    }

    private static void register() throws GeneralSecurityException {
        HybridConfig.register();
        SignatureConfig.register();
    }
}
