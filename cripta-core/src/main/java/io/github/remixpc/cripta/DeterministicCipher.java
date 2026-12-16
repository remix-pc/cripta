package io.github.remixpc.cripta;

import com.google.crypto.tink.DeterministicAead;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.util.Base64;

/**
 * Deterministic authenticated encryption (AES-256-SIV via Tink): the same value and context always give the same
 * ciphertext, so the column can be searched with {@code =} and used in unique constraints.
 *
 * <p>Trade-off: it reveals which rows hold equal values. Prefer {@link FieldCipher} plus a {@link BlindIndexer} when
 * you need case-insensitive or normalized search. Never use it for low-cardinality fields (sex, state, yes/no).
 *
 * <p>Format: {@code cripta1d:} + Base64url of the Tink ciphertext.
 */
public final class DeterministicCipher {
    public static final String TEXT_PREFIX = "cripta1d:";
    private static final Base64.Encoder B64 = Base64.getUrlEncoder().withoutPadding();
    private static final Base64.Decoder B64D = Base64.getUrlDecoder();

    private final DeterministicAead daead;
    private final int primaryKeyId;

    public DeterministicCipher(KeyProvider keys) {
        this.daead = Primitives.get(keys, Purpose.DAEAD, DeterministicAead.class);
        this.primaryKeyId = keys.keyset(Purpose.DAEAD).getPrimary().getId();
    }

    public String encrypt(String plaintext, String context) {
        return CriptaObservers.observe("deterministic", "encrypt", () -> encrypt0(plaintext, context));
    }

    private String encrypt0(String plaintext, String context) {
        if (plaintext == null) {
            return null;
        }
        try {
            byte[] ct = daead.encryptDeterministically(plaintext.getBytes(StandardCharsets.UTF_8),
                    Primitives.associatedData("det", context));
            return TEXT_PREFIX + B64.encodeToString(ct);
        } catch (GeneralSecurityException e) {
            throw new CriptaException("Deterministic encryption failed for context '" + context + "'", e);
        }
    }

    public String decrypt(String stored, String context) {
        return CriptaObservers.observe("deterministic", "decrypt", () -> decrypt0(stored, context));
    }

    private String decrypt0(String stored, String context) {
        if (stored == null) {
            return null;
        }
        if (!stored.startsWith(TEXT_PREFIX)) {
            throw new CriptaException("Value for context '" + context + "' is not in cripta deterministic format");
        }
        try {
            byte[] pt = daead.decryptDeterministically(B64D.decode(stored.substring(TEXT_PREFIX.length())),
                    Primitives.associatedData("det", context));
            return new String(pt, StandardCharsets.UTF_8);
        } catch (GeneralSecurityException | IllegalArgumentException e) {
            throw new CriptaException("Decryption failed for context '" + context
                    + "' (wrong key, wrong context or tampered value)");
        }
    }

    /** True if the value is in deterministic format. */
    public static boolean isEncrypted(String stored) {
        return stored != null && stored.startsWith(TEXT_PREFIX);
    }

    /** True if the value was encrypted with the current primary key (see {@link FieldCipher#usesPrimaryKey}). */
    public boolean usesPrimaryKey(String stored) {
        return isEncrypted(stored) && Primitives.tinkKeyId(
                Primitives.decodeOrNull(B64D, stored.substring(TEXT_PREFIX.length())), 0) == primaryKeyId;
    }

    @Override
    public String toString() {
        return "DeterministicCipher[AES256_SIV]";
    }
}
