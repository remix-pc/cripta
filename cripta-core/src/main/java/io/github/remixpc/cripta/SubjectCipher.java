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
            super("Subject " + subjectId + " was forgotten; their data can no longer be decrypted");
        }
    }

    private record Cached(Aead aead, Instant expiresAt) {
    }

    private final Aead keyEncryptionKey;
    private final SubjectKeyStore store;
    private final Duration cacheTtl;
    private final Clock clock;
    private final Map<String, Cached> cache = new ConcurrentHashMap<>();

    public SubjectCipher(KeyProvider keys, SubjectKeyStore store) {
        this(keys, store, Duration.ofSeconds(60), Clock.systemUTC());
    }

    public SubjectCipher(KeyProvider keys, SubjectKeyStore store, Duration cacheTtl, Clock clock) {
        this.keyEncryptionKey = Primitives.get(keys, Purpose.AEAD, Aead.class);
        this.store = store;
        this.cacheTtl = cacheTtl;
        this.clock = clock;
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

    /** Deletes the subject's key. Irreversible. Returns false if the subject had no key. */
    public boolean forget(String subjectId) {
        cache.remove(subjectId);
        return store.delete(subjectId);
    }

    private Aead aead(String subjectId, boolean create) throws GeneralSecurityException {
        Instant now = clock.instant();
        Cached cached = cache.get(subjectId);
        if (cached != null && now.isBefore(cached.expiresAt())) {
            return cached.aead();
        }
        String json = store.load(subjectId).orElse(null);
        if (json == null) {
            if (!create) {
                throw new SubjectForgottenException(subjectId);
            }
            KeysetHandle fresh = KeysetHandle.generateNew(PredefinedAeadParameters.AES256_GCM);
            String encrypted = TinkJsonProtoKeysetFormat.serializeEncryptedKeyset(fresh, keyEncryptionKey,
                    keysetAssociatedData(subjectId));
            if (!store.saveIfAbsent(subjectId, encrypted)) {
                json = store.load(subjectId).orElseThrow(() -> new SubjectForgottenException(subjectId));
            } else {
                json = encrypted;
            }
        }
        KeysetHandle handle = TinkJsonProtoKeysetFormat.parseEncryptedKeyset(json, keyEncryptionKey,
                keysetAssociatedData(subjectId));
        Aead aead = handle.getPrimitive(RegistryConfiguration.get(), Aead.class);
        cache.put(subjectId, new Cached(aead, now.plus(cacheTtl)));
        return aead;
    }

    private static byte[] keysetAssociatedData(String subjectId) {
        return Primitives.associatedData("subject-keyset", requireSubject(subjectId));
    }

    private static byte[] associatedData(String subjectId, String context) {
        return Primitives.associatedData("subject", requireSubject(subjectId) + "\u0000" + context);
    }

    private static String requireSubject(String subjectId) {
        if (subjectId == null || subjectId.isBlank() || subjectId.length() > 128) {
            throw new CriptaException("Subject id must be 1-128 characters");
        }
        return subjectId;
    }
}
