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
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.Function;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * One AES-256-GCM keyset per owner (person or tenant), stored encrypted ("wrapped") by the application AEAD keyset,
 * created on first use, cached for a while, rotatable and deletable. Shared by {@link SubjectCipher} and
 * {@link TenantCipher}.
 */
final class Keyring {
    private record Cached(Aead aead, int primaryKeyId, Instant expiresAt) {
    }

    private static final Pattern ENCRYPTED_KEYSET = Pattern.compile("\"encryptedKeyset\"\\s*:\\s*\"([^\"]+)\"");

    private final Aead keyEncryptionKey;
    private final int keyEncryptionPrimaryId;
    private final SubjectKeyStore store;
    private final String domain;
    private final Duration cacheTtl;
    private final Clock clock;
    private final Function<String, CriptaException> missing;
    private final java.util.function.Predicate<String> mayCreate;
    private final Function<String, CriptaException> refused;
    private final Map<String, Cached> cache = new ConcurrentHashMap<>();

    Keyring(KeyProvider keys, SubjectKeyStore store, String domain, Duration cacheTtl, Clock clock,
            Function<String, CriptaException> missing) {
        this(keys, store, domain, cacheTtl, clock, missing, owner -> true, missing);
    }

    /** {@code mayCreate} gates the creation of a key for an owner that has none; {@code refused} is thrown if not. */
    Keyring(KeyProvider keys, SubjectKeyStore store, String domain, Duration cacheTtl, Clock clock,
            Function<String, CriptaException> missing, java.util.function.Predicate<String> mayCreate,
            Function<String, CriptaException> refused) {
        this.mayCreate = mayCreate;
        this.refused = refused;
        this.keyEncryptionKey = Primitives.get(keys, Purpose.AEAD, Aead.class);
        this.keyEncryptionPrimaryId = keys.keyset(Purpose.AEAD).getPrimary().getId();
        this.store = store;
        this.domain = domain;
        this.cacheTtl = cacheTtl;
        this.clock = clock;
        this.missing = missing;
    }

    /** The owner's Aead; creates the key if {@code create}, else throws the "missing" exception. */
    Aead aead(String owner, boolean create) throws GeneralSecurityException {
        return load(owner, create).aead();
    }

    /** True if the ciphertext (Tink-prefixed, at {@code offset}) uses the owner's primary key. */
    boolean usesPrimaryKey(String owner, byte[] ciphertext, int offset) {
        try {
            return Primitives.tinkKeyId(ciphertext, offset) == load(requireOwner(owner), false).primaryKeyId();
        } catch (GeneralSecurityException e) {
            throw new CriptaException("Could not read the key of " + describe(owner), e);
        }
    }

    private Cached load(String owner, boolean create) throws GeneralSecurityException {
        Instant now = clock.instant();
        Cached cached = cache.get(owner);
        if (cached != null && now.isBefore(cached.expiresAt())) {
            return cached;
        }
        String json = store.load(owner).orElse(null);
        if (json == null) {
            if (!create) {
                throw missing.apply(owner);
            }
            if (!mayCreate.test(owner)) {
                throw refused.apply(owner);
            }
            KeysetHandle fresh = KeysetHandle.generateNew(PredefinedAeadParameters.AES256_GCM);
            String wrapped = wrap(owner, fresh);
            json = store.saveIfAbsent(owner, wrapped) ? wrapped
                    : store.load(owner).orElseThrow(() -> missing.apply(owner));
        }
        KeysetHandle handle = unwrap(owner, json);
        Cached fresh = new Cached(handle.getPrimitive(RegistryConfiguration.get(), Aead.class),
                handle.getPrimary().getId(), now.plus(cacheTtl));
        cache.put(owner, fresh);
        return fresh;
    }

    /**
     * Adds a new primary key to the owner's keyset. Old values still decrypt; new ones use the new key. Other nodes
     * pick it up when their cache expires.
     */
    void rotate(String owner) {
        requireOwner(owner);
        for (int attempt = 0; attempt < 3; attempt++) {
            String json = store.load(owner).orElseThrow(() -> missing.apply(owner));
            try {
                KeysetHandle rotated = Keysets.rotate(unwrap(owner, json), Purpose.AEAD);
                if (store.replace(owner, json, wrap(owner, rotated))) {
                    cache.remove(owner);
                    return;
                }
            } catch (GeneralSecurityException e) {
                throw new CriptaException("Could not rotate the key of " + describe(owner), e);
            }
        }
        throw new CriptaException("The key of " + describe(owner) + " kept changing; try again");
    }

    /**
     * Re-wraps every owner key not wrapped with the current application AEAD key, so the old application key can be
     * removed from the keyset afterwards. Owner keys themselves do not change, so no data is re-encrypted.
     */
    long rewrapAll(int batchSize) {
        long rewrapped = 0;
        long failed = 0;
        String after = null;
        while (true) {
            List<String> ids = store.ids(after, batchSize);
            for (String owner : ids) {
                // One unreadable key must not keep every other key on the old application key.
                try {
                    String json = store.load(owner).orElse(null);
                    if (json == null || wrappedWithPrimary(json)) {
                        continue;
                    }
                    if (store.replace(owner, json, wrap(owner, unwrap(owner, json)))) {
                        rewrapped++;
                    }
                } catch (GeneralSecurityException | RuntimeException e) {
                    failed++;
                }
            }
            if (ids.size() < batchSize) {
                break;
            }
            after = ids.getLast();
        }
        if (failed > 0) {
            // Owner ids are not named: subject ids may be personal data.
            throw new CriptaException(failed + " key(s) of " + domain + " could not be re-wrapped (corrupted, or"
                    + " wrapped with an application key no longer in the keyset); " + rewrapped
                    + " were re-wrapped. Keep the old application key until they are fixed or forgotten.");
        }
        return rewrapped;
    }

    /**
     * Removes every key of the owner's keyset except the primary one. Values encrypted with the removed keys become
     * unreadable, so re-encrypt the owner's values first (e.g. {@link ColumnMigrator#reencryptTenantValues}).
     * Returns how many keys were removed.
     */
    int removeOlderKeys(String owner) {
        requireOwner(owner);
        Integer expectedPrimary = null;
        for (int attempt = 0; attempt < 3; attempt++) {
            String json = store.load(owner).orElseThrow(() -> missing.apply(owner));
            try {
                KeysetHandle current = unwrap(owner, json);
                int primary = current.getPrimary().getId();
                if (expectedPrimary == null) {
                    expectedPrimary = primary;
                } else if (expectedPrimary != primary) {
                    // A concurrent rotation: values were re-encrypted for the old primary, which would now be removed.
                    throw new CriptaException("The key of " + describe(owner) + " was rotated while its older keys"
                            + " were being removed; nothing was removed. Re-encrypt its values, then try again.");
                }
                KeysetHandle.Builder builder = KeysetHandle.newBuilder(current);
                int removed = 0;
                for (int i = builder.size() - 1; i >= 0; i--) {
                    if (!builder.getAt(i).isPrimary()) {
                        builder.deleteAt(i);
                        removed++;
                    }
                }
                if (removed == 0) {
                    return 0;
                }
                if (store.replace(owner, json, wrap(owner, builder.build()))) {
                    cache.remove(owner);
                    return removed;
                }
            } catch (GeneralSecurityException e) {
                throw new CriptaException("Could not remove older keys of " + describe(owner), e);
            }
        }
        throw new CriptaException("The key of " + describe(owner) + " kept changing; try again");
    }

    KeyWrapStatus wrapStatus(int batchSize) {
        long keys = 0;
        long primary = 0;
        String after = null;
        while (true) {
            List<String> ids = store.ids(after, batchSize);
            for (String owner : ids) {
                String json = store.load(owner).orElse(null);
                if (json != null) {
                    keys++;
                    primary += wrappedWithPrimary(json) ? 1 : 0;
                }
            }
            if (ids.size() < batchSize) {
                return new KeyWrapStatus(keys, primary, keys - primary);
            }
            after = ids.getLast();
        }
    }

    private boolean wrappedWithPrimary(String json) {
        Matcher m = ENCRYPTED_KEYSET.matcher(json);
        return m.find() && Primitives.tinkKeyId(Primitives.decodeOrNull(Base64.getDecoder(), m.group(1)), 0)
                == keyEncryptionPrimaryId;
    }

    private String wrap(String owner, KeysetHandle handle) throws GeneralSecurityException {
        return TinkJsonProtoKeysetFormat.serializeEncryptedKeyset(handle, keyEncryptionKey, keysetAssociatedData(owner));
    }

    private KeysetHandle unwrap(String owner, String json) throws GeneralSecurityException {
        return TinkJsonProtoKeysetFormat.parseEncryptedKeyset(json, keyEncryptionKey, keysetAssociatedData(owner));
    }

    boolean delete(String owner) {
        cache.remove(owner);
        return store.delete(owner);
    }

    /** Drops the owner's cached key on this node only; the next use reads the store again. */
    void evict(String owner) {
        cache.remove(owner);
    }

    byte[] associatedData(String owner, String context) {
        return Primitives.associatedData(domain, requireOwner(owner) + "\u0000" + context);
    }

    private byte[] keysetAssociatedData(String owner) {
        return Primitives.associatedData(domain + "-keyset", requireOwner(owner));
    }

    /** Tenant ids appear in messages; subject ids may be personal data (a CPF, an e-mail), so they never do. */
    private String describe(String owner) {
        return "tenant".equals(domain) ? "tenant " + owner : domain;
    }

    String requireOwner(String owner) {
        if (owner == null || owner.isBlank() || owner.length() > 128
                || owner.chars().anyMatch(Character::isISOControl)) {
            throw new CriptaException("Owner id (" + domain + ") must be 1-128 characters without control characters");
        }
        return owner;
    }
}
