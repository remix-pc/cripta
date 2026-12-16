package io.github.remixpc.cripta;

import com.google.crypto.tink.Aead;
import com.google.crypto.tink.InsecureSecretKeyAccess;
import com.google.crypto.tink.KeysetHandle;
import com.google.crypto.tink.Parameters;
import com.google.crypto.tink.TinkJsonProtoKeysetFormat;
import com.google.crypto.tink.aead.AeadConfig;
import com.google.crypto.tink.aead.PredefinedAeadParameters;
import com.google.crypto.tink.daead.DeterministicAeadConfig;
import com.google.crypto.tink.daead.PredefinedDeterministicAeadParameters;
import com.google.crypto.tink.mac.HmacParameters;
import com.google.crypto.tink.mac.MacConfig;
import com.google.crypto.tink.streamingaead.PredefinedStreamingAeadParameters;
import com.google.crypto.tink.streamingaead.StreamingAeadConfig;

import java.security.GeneralSecurityException;

/** Generate, rotate, serialize and load Tink keysets in JSON format. */
public final class Keysets {
    private static final Parameters HMAC_SHA256_NO_PREFIX;

    static {
        try {
            register();
            // No key-id prefix on tags: blind indexes and token tags stay short, and verification still tries
            // every key in the keyset, so tokens signed before a rotation keep verifying.
            HMAC_SHA256_NO_PREFIX = HmacParameters.builder()
                    .setKeySizeBytes(32).setTagSizeBytes(32)
                    .setHashType(HmacParameters.HashType.SHA256)
                    .setVariant(HmacParameters.Variant.NO_PREFIX)
                    .build();
        } catch (GeneralSecurityException e) {
            throw new ExceptionInInitializerError(e);
        }
    }

    private Keysets() {
    }

    /** Registers every Tink primitive cripta uses. Idempotent. */
    static void register() throws GeneralSecurityException {
        AeadConfig.register();
        DeterministicAeadConfig.register();
        MacConfig.register();
        StreamingAeadConfig.register();
    }

    static Parameters parametersFor(Purpose purpose) {
        return switch (purpose) {
            case AEAD -> PredefinedAeadParameters.AES256_GCM;
            case DAEAD -> PredefinedDeterministicAeadParameters.AES256_SIV;
            case MAC -> HMAC_SHA256_NO_PREFIX;
            case STREAMING -> PredefinedStreamingAeadParameters.AES256_GCM_HKDF_4KB;
        };
    }

    /** A new keyset with one random key. */
    public static KeysetHandle generate(Purpose purpose) {
        try {
            return KeysetHandle.generateNew(parametersFor(purpose));
        } catch (GeneralSecurityException e) {
            throw new CriptaException("Could not generate keyset for " + purpose, e);
        }
    }

    /**
     * Adds a new key and makes it primary. Old keys stay, so data encrypted with them still decrypts.
     * New data is encrypted with the new key.
     *
     * <p>Careful with {@link Purpose#DAEAD} and {@link Purpose#MAC}: equality searches (deterministic columns, blind
     * indexes) only match values produced with the same key, so rows must be re-encrypted or re-indexed after rotating.
     */
    public static KeysetHandle rotate(KeysetHandle current, Purpose purpose) {
        try {
            return KeysetHandle.newBuilder(current)
                    .addEntry(KeysetHandle.generateEntryFromParameters(parametersFor(purpose))
                            .withRandomId().makePrimary())
                    .build();
        } catch (GeneralSecurityException e) {
            throw new CriptaException("Could not rotate keyset for " + purpose, e);
        }
    }

    /** Serializes a keyset encrypted with the master key (safe to store in config or a file). */
    public static String toEncryptedJson(KeysetHandle handle, Aead masterKey, Purpose purpose) {
        try {
            return TinkJsonProtoKeysetFormat.serializeEncryptedKeyset(handle, masterKey, purpose.keysetAssociatedData());
        } catch (GeneralSecurityException e) {
            throw new CriptaException("Could not serialize keyset for " + purpose, e);
        }
    }

    /** Serializes a keyset in cleartext. Only for local development and tests. */
    public static String toCleartextJson(KeysetHandle handle) {
        try {
            return TinkJsonProtoKeysetFormat.serializeKeyset(handle, InsecureSecretKeyAccess.get());
        } catch (GeneralSecurityException e) {
            throw new CriptaException("Could not serialize keyset", e);
        }
    }

    /**
     * Loads a keyset from JSON.
     *
     * @param masterKey      KEK that encrypted the keyset; if null the JSON must be a cleartext keyset
     * @param allowCleartext must be true to accept a cleartext keyset (development only)
     */
    public static KeysetHandle fromJson(String json, Purpose purpose, Aead masterKey, boolean allowCleartext) {
        return fromJson(json, purpose, masterKey, allowCleartext, false);
    }

    /**
     * Like {@link #fromJson(String, Purpose, Aead, boolean)}.
     *
     * @param allowNonstandard accept keys with other parameters than the ones cripta generates (AES-256-GCM,
     *                         AES-256-SIV, HMAC-SHA256 with 32-byte tags, AES-256-GCM-HKDF 4 KB), e.g. keys imported
     *                         from elsewhere. Only to migrate away from them: rotate to a standard key, re-encrypt,
     *                         then remove the old key.
     */
    public static KeysetHandle fromJson(String json, Purpose purpose, Aead masterKey, boolean allowCleartext,
                                        boolean allowNonstandard) {
        KeysetHandle handle = parse(json, purpose, masterKey, allowCleartext);
        if (!allowNonstandard) {
            requireStandard(handle, purpose);
        }
        return handle;
    }

    /** Every enabled key must have the parameters {@link #generate} and {@link #rotate} use for the purpose. */
    static void requireStandard(KeysetHandle handle, Purpose purpose) {
        Parameters expected = parametersFor(purpose);
        for (int i = 0; i < handle.size(); i++) {
            KeysetHandle.Entry entry = handle.getAt(i);
            if (entry.getStatus() == com.google.crypto.tink.KeyStatus.ENABLED
                    && !expected.equals(entry.getKey().getParameters())) {
                throw new CriptaException("Keyset for " + purpose + " has a key (id " + entry.getId() + ") with other"
                        + " parameters than cripta's (" + expected + "). Rotate to a standard key, or allow"
                        + " nonstandard keysets while you migrate (cripta.allow-nonstandard-keysets /"
                        + " CRIPTA_ALLOW_NONSTANDARD_KEYSETS).");
            }
        }
    }

    private static KeysetHandle parse(String json, Purpose purpose, Aead masterKey, boolean allowCleartext) {
        if (json == null || json.isBlank()) {
            throw new CriptaException("Keyset for " + purpose + " is empty");
        }
        try {
            if (masterKey != null) {
                return TinkJsonProtoKeysetFormat.parseEncryptedKeyset(json, masterKey, purpose.keysetAssociatedData());
            }
        } catch (GeneralSecurityException e) {
            throw new CriptaException("Could not decrypt keyset for " + purpose
                    + " (wrong master key, or keyset belongs to another purpose)", e);
        }
        if (!allowCleartext) {
            throw new CriptaException("Keyset for " + purpose + " is not encrypted and no master key is configured."
                    + " Set a master key, or allow cleartext keysets for local development only.");
        }
        try {
            return TinkJsonProtoKeysetFormat.parseKeyset(json, InsecureSecretKeyAccess.get());
        } catch (GeneralSecurityException e) {
            throw new CriptaException("Could not parse keyset for " + purpose, e);
        }
    }
}
