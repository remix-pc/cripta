package io.github.remixpc.cripta;

import com.google.crypto.tink.Aead;
import com.google.crypto.tink.RegistryConfiguration;
import com.google.crypto.tink.aead.AeadConfig;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.util.Arrays;
import java.util.Base64;
import java.util.Objects;

/**
 * Randomized authenticated encryption (AES-256-GCM via Tink) of single field values.
 *
 * <p>Every value is bound to a <em>context</em> (associated data), normally {@code "Entity.field"}.
 * A ciphertext copied into another column fails to decrypt instead of silently showing the wrong data.
 *
 * <p>Formats:
 * <ul>
 *   <li>text: {@code cripta1:} + Base64url (no padding) of the Tink ciphertext</li>
 *   <li>binary: one version byte {@code 0x01} + the Tink ciphertext</li>
 * </ul>
 * The Tink ciphertext starts with the id of the key that produced it, so rotated keysets keep decrypting old data.
 * Encrypting the same value twice gives different results, so encrypted fields cannot be searched with {@code =}.
 */
public final class FieldCipher {
    public static final String TEXT_PREFIX = "cripta1:";
    static final byte BINARY_VERSION = 0x01;

    private static final Base64.Encoder B64 = Base64.getUrlEncoder().withoutPadding();
    private static final Base64.Decoder B64D = Base64.getUrlDecoder();

    private final Aead aead;
    private final int primaryKeyId;

    public FieldCipher(KeyProvider keys) {
        try {
            AeadConfig.register();
            this.aead = keys.keyset(Purpose.AEAD).getPrimitive(RegistryConfiguration.get(), Aead.class);
            this.primaryKeyId = keys.keyset(Purpose.AEAD).getPrimary().getId();
        } catch (GeneralSecurityException e) {
            throw new CriptaException("Could not create AEAD primitive", e);
        }
    }

    /** Encrypts text. Returns null for null. */
    public String encrypt(String plaintext, String context) {
        return CriptaObservers.observe("field", "encrypt", () -> encrypt0(plaintext, context));
    }

    private String encrypt0(String plaintext, String context) {
        if (plaintext == null) {
            return null;
        }
        byte[] raw = plaintext.getBytes(StandardCharsets.UTF_8);
        try {
            return TEXT_PREFIX + B64.encodeToString(seal(raw, context));
        } finally {
            Arrays.fill(raw, (byte) 0);
        }
    }

    /** Decrypts text produced by {@link #encrypt(String, String)} with the same context. Returns null for null. */
    public String decrypt(String stored, String context) {
        return CriptaObservers.observe("field", "decrypt", () -> decrypt0(stored, context));
    }

    private String decrypt0(String stored, String context) {
        if (stored == null) {
            return null;
        }
        if (!isEncrypted(stored)) {
            throw new CriptaException("Value for context '" + context + "' is not in cripta format");
        }
        byte[] ciphertext;
        try {
            ciphertext = B64D.decode(stored.substring(TEXT_PREFIX.length()));
        } catch (IllegalArgumentException e) {
            throw new CriptaException("Value for context '" + context + "' is not valid Base64url");
        }
        byte[] raw = open(ciphertext, context);
        try {
            return new String(raw, StandardCharsets.UTF_8);
        } finally {
            Arrays.fill(raw, (byte) 0);
        }
    }

    /** Encrypts bytes. Returns null for null. */
    public byte[] encryptBytes(byte[] plaintext, String context) {
        return CriptaObservers.observe("field", "encrypt", () -> encryptBytes0(plaintext, context));
    }

    private byte[] encryptBytes0(byte[] plaintext, String context) {
        if (plaintext == null) {
            return null;
        }
        byte[] ciphertext = seal(plaintext, context);
        byte[] out = new byte[ciphertext.length + 1];
        out[0] = BINARY_VERSION;
        System.arraycopy(ciphertext, 0, out, 1, ciphertext.length);
        return out;
    }

    /** Decrypts bytes produced by {@link #encryptBytes(byte[], String)} with the same context. */
    public byte[] decryptBytes(byte[] stored, String context) {
        return CriptaObservers.observe("field", "decrypt", () -> decryptBytes0(stored, context));
    }

    private byte[] decryptBytes0(byte[] stored, String context) {
        if (stored == null) {
            return null;
        }
        if (stored.length < 2 || stored[0] != BINARY_VERSION) {
            throw new CriptaException("Value for context '" + context + "' is not in cripta binary format");
        }
        return open(Arrays.copyOfRange(stored, 1, stored.length), context);
    }

    /**
     * True if the value was encrypted with the current primary key. False means it was encrypted with an older key
     * and should be re-encrypted after a rotation. A malformed value also gives false; it never throws.
     */
    public boolean usesPrimaryKey(String stored) {
        return isEncrypted(stored) && Primitives.tinkKeyId(
                Primitives.decodeOrNull(B64D, stored.substring(TEXT_PREFIX.length())), 0) == primaryKeyId;
    }

    /** Binary variant of {@link #usesPrimaryKey(String)}. */
    public boolean usesPrimaryKey(byte[] stored) {
        return stored != null && stored.length > 1 && stored[0] == BINARY_VERSION
                && Primitives.tinkKeyId(stored, 1) == primaryKeyId;
    }

    /** True if the text looks like a value produced by this class (useful when migrating plaintext columns). */
    public static boolean isEncrypted(String stored) {
        return stored != null && stored.startsWith(TEXT_PREFIX);
    }

    private byte[] seal(byte[] plaintext, String context) {
        try {
            return aead.encrypt(plaintext, associatedData(context));
        } catch (GeneralSecurityException e) {
            throw new CriptaException("Encryption failed for context '" + context + "'", e);
        }
    }

    private byte[] open(byte[] ciphertext, String context) {
        try {
            return aead.decrypt(ciphertext, associatedData(context));
        } catch (GeneralSecurityException e) {
            // Do not chain the cause: it adds nothing and some providers echo input sizes.
            throw new CriptaException("Decryption failed for context '" + context
                    + "' (wrong key, wrong context or tampered value)");
        }
    }

    /**
     * The shape of the associated data other primitives build on the same AEAD keyset ({@code <domain>|<len>:...},
     * e.g. the wrapping of tenant and subject keys). A field context of that shape could open their ciphertexts.
     */
    private static final java.util.regex.Pattern RESERVED = java.util.regex.Pattern.compile("[^|]*\\|\\d+:.*",
            java.util.regex.Pattern.DOTALL);

    private static byte[] associatedData(String context) {
        Objects.requireNonNull(context, "context");
        if (context.isBlank()) {
            throw new CriptaException("Encryption context must not be blank");
        }
        if (RESERVED.matcher(context).matches()) {
            throw new CriptaException("Encryption contexts of the form '<name>|<number>:...' are reserved by cripta");
        }
        return ("cripta1|" + context).getBytes(StandardCharsets.UTF_8);
    }

    @Override
    public String toString() {
        return "FieldCipher[AES256_GCM]";
    }
}
