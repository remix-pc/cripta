package io.github.remixpc.cripta;

import com.google.crypto.tink.Aead;
import com.google.crypto.tink.KeysetHandle;
import com.google.crypto.tink.RegistryConfiguration;
import com.google.crypto.tink.TinkJsonProtoKeysetFormat;
import com.google.crypto.tink.aead.PredefinedAeadParameters;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Crypto-shredding: each data subject (person) gets their own key. {@link #forget(String)} deletes it, which makes
 * every value encrypted for that person unreadable everywhere at once: database, replicas, logs and backups.
 * Useful for the LGPD/GDPR right to erasure when data cannot be hunted down row by row.
 *
 * <p>Subject keys are stored by a {@link SubjectKeyStore}, encrypted with the application AEAD keyset. Values are
 * bound to the subject and a context, so a value cannot be moved to another person or column.
 *
 * <p>Format: {@code cripta1s:} + Base64url.
 *
 * <p>Keys are cached for {@code cacheTtl}. In a cluster, other nodes may still decrypt a forgotten subject's data
 * until their cache expires; keep the TTL short.
 */
public final class SubjectCipher {
    public static final String TEXT_PREFIX = "cripta1s:";
    private static final Base64.Encoder B64 = Base64.getUrlEncoder().withoutPadding();
    private static final Base64.Decoder B64D = Base64.getUrlDecoder();

    /** The subject's key was deleted: their data is gone for good. */
    public static class SubjectForgottenException extends CriptaException {
        public SubjectForgottenException(String subjectId) {
            super("The subject was forgotten; their data can no longer be decrypted");
            this.subjectId = subjectId;
        }

        private final transient String subjectId;

        /** The subject id, kept out of the message because it may be personal data. */
        public String subjectId() {
            return subjectId;
        }
    }

    private final Keyring keyring;

    public SubjectCipher(KeyProvider keys, SubjectKeyStore store) {
        this(keys, store, Duration.ofSeconds(60), Clock.systemUTC());
    }

    public SubjectCipher(KeyProvider keys, SubjectKeyStore store, Duration cacheTtl, Clock clock) {
        this.keyring = new Keyring(keys, store, "subject", cacheTtl, clock, SubjectForgottenException::new);
    }

    /** Encrypts for the subject, creating their key on first use. */
    public String encrypt(String subjectId, String plaintext, String context) {
        return CriptaObservers.observe("subject", "encrypt", () -> encrypt0(subjectId, plaintext, context));
    }

    private String encrypt0(String subjectId, String plaintext, String context) {
        if (plaintext == null) {
            return null;
        }
        try {
            byte[] ct = aead(subjectId, true).encrypt(plaintext.getBytes(StandardCharsets.UTF_8),
                    associatedData(subjectId, context));
            return TEXT_PREFIX + B64.encodeToString(ct);
        } catch (GeneralSecurityException e) {
            throw new CriptaException("Encryption failed for context '" + context + "'", e);
        }
    }

    /**
     * @throws SubjectForgottenException if the subject was forgotten
     */
    public String decrypt(String subjectId, String stored, String context) {
        return CriptaObservers.observe("subject", "decrypt", () -> decrypt0(subjectId, stored, context));
    }

    private String decrypt0(String subjectId, String stored, String context) {
        if (stored == null) {
            return null;
        }
        if (!stored.startsWith(TEXT_PREFIX)) {
            throw new CriptaException("Value for context '" + context + "' is not in cripta subject format");
        }
        try {
            byte[] pt = aead(subjectId, false).decrypt(B64D.decode(stored.substring(TEXT_PREFIX.length())),
                    associatedData(subjectId, context));
            return new String(pt, StandardCharsets.UTF_8);
        } catch (GeneralSecurityException | IllegalArgumentException e) {
            throw new CriptaException("Decryption failed for context '" + context
                    + "' (wrong subject, wrong context or tampered value)");
        }
    }

    /** Re-wraps subject keys with the current application AEAD key; returns how many changed. */
    public long rewrapKeys() {
        return keyring.rewrapAll(500);
    }

    public KeyWrapStatus keyWrapStatus() {
        return keyring.wrapStatus(500);
    }

    /**
     * Deletes the subject's key. Irreversible. Returns false if the subject had no key. Other nodes keep the key
     * cached until their cache expires ({@code cacheTtl}) or they call {@link #evict}.
     */
    public boolean forget(String subjectId) {
        return keyring.delete(subjectId);
    }

    /**
     * Drops this node's cached key of the subject, so a {@link #forget} done on another node takes effect here at
     * once, for example on a "subject forgotten" message. Changes nothing in the store.
     */
    public void evict(String subjectId) {
        keyring.evict(subjectId);
    }

    private Aead aead(String subjectId, boolean create) throws GeneralSecurityException {
        return keyring.aead(keyring.requireOwner(subjectId), create);
    }

    private byte[] associatedData(String subjectId, String context) {
        return keyring.associatedData(subjectId, context);
    }
}
