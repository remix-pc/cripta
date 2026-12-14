package io.github.remixpc.cripta;

import com.google.crypto.tink.Aead;
import com.google.crypto.tink.KeysetHandle;
import com.google.crypto.tink.RegistryConfiguration;
import com.google.crypto.tink.TinkJsonProtoKeysetFormat;
import com.google.crypto.tink.aead.PredefinedAeadParameters;

import java.security.GeneralSecurityException;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.Function;

/**
 * One AES-256-GCM keyset per owner (person or tenant), stored encrypted by the application AEAD keyset, created on
 * first use, cached for a while and deletable. Shared by {@link SubjectCipher} and {@link TenantCipher}.
 */
final class Keyring {
    private record Cached(Aead aead, Instant expiresAt) {
    }

    private final Aead keyEncryptionKey;
    private final SubjectKeyStore store;
    private final String domain;
    private final Duration cacheTtl;
    private final Clock clock;
    private final Function<String, CriptaException> missing;
    private final Map<String, Cached> cache = new ConcurrentHashMap<>();

    Keyring(KeyProvider keys, SubjectKeyStore store, String domain, Duration cacheTtl, Clock clock,
            Function<String, CriptaException> missing) {
        this.keyEncryptionKey = Primitives.get(keys, Purpose.AEAD, Aead.class);
        this.store = store;
        this.domain = domain;
        this.cacheTtl = cacheTtl;
        this.clock = clock;
        this.missing = missing;
    }

    /** The owner's Aead; creates the key if {@code create}, else throws the "missing" exception. */
    Aead aead(String owner, boolean create) throws GeneralSecurityException {
        Instant now = clock.instant();
        Cached cached = cache.get(owner);
        if (cached != null && now.isBefore(cached.expiresAt())) {
            return cached.aead();
        }
        String json = store.load(owner).orElse(null);
        if (json == null) {
            if (!create) {
                throw missing.apply(owner);
            }
            KeysetHandle fresh = KeysetHandle.generateNew(PredefinedAeadParameters.AES256_GCM);
            String encrypted = TinkJsonProtoKeysetFormat.serializeEncryptedKeyset(fresh, keyEncryptionKey,
                    keysetAssociatedData(owner));
            json = store.saveIfAbsent(owner, encrypted) ? encrypted
                    : store.load(owner).orElseThrow(() -> missing.apply(owner));
        }
        KeysetHandle handle = TinkJsonProtoKeysetFormat.parseEncryptedKeyset(json, keyEncryptionKey,
                keysetAssociatedData(owner));
        Aead aead = handle.getPrimitive(RegistryConfiguration.get(), Aead.class);
        cache.put(owner, new Cached(aead, now.plus(cacheTtl)));
        return aead;
    }

    boolean delete(String owner) {
        cache.remove(owner);
        return store.delete(owner);
    }

    byte[] associatedData(String owner, String context) {
        return Primitives.associatedData(domain, requireOwner(owner) + "\u0000" + context);
    }

    private byte[] keysetAssociatedData(String owner) {
        return Primitives.associatedData(domain + "-keyset", requireOwner(owner));
    }

    String requireOwner(String owner) {
        if (owner == null || owner.isBlank() || owner.length() > 128) {
            throw new CriptaException("Owner id (" + domain + ") must be 1-128 characters");
        }
        return owner;
    }
}
