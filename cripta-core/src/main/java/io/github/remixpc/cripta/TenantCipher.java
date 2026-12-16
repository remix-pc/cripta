package io.github.remixpc.cripta;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.time.Clock;
import java.time.Duration;
import java.util.Arrays;
import java.util.Base64;

/**
 * One key per tenant, for multi-tenant applications. A value encrypted for tenant A only decrypts as tenant A, so a
 * missing {@code where tenant_id = ?} returns errors instead of another customer's data, and a leaked tenant key
 * exposes only that tenant. {@link #forget(String)} erases a whole tenant at once (crypto-shredding).
 *
 * <p>Tenant keys are stored by a {@link SubjectKeyStore} (e.g. a {@link JdbcSubjectKeyStore} on
 * {@code cripta_tenant_key}), encrypted with the application AEAD keyset, and cached for {@code cacheTtl}.
 *
 * <p>Formats: text {@code cripta1t:} + Base64url; binary {@code 0x02} + ciphertext.
 */
public final class TenantCipher {
    public static final String TEXT_PREFIX = "cripta1t:";
    static final byte BINARY_VERSION = 0x02;
    private static final Base64.Encoder B64 = Base64.getUrlEncoder().withoutPadding();
    private static final Base64.Decoder B64D = Base64.getUrlDecoder();

    /** The tenant's key was deleted, or the tenant never had one. */
    public static class TenantKeyMissingException extends CriptaException {
        public TenantKeyMissingException(String tenantId) {
            super("Tenant " + tenantId + " has no key (forgotten or never written); its data cannot be decrypted");
        }
    }

    /** The tenant has no key and the {@link TenantKeyPolicy} does not allow creating one. */
    public static class TenantNotAllowedException extends CriptaException {
        public TenantNotAllowedException() {
            // No tenant id: refused ids are often made up by whoever sent the request.
            super("This tenant has no key and the TenantKeyPolicy does not allow creating one");
        }
    }

    private final Keyring keyring;

    public TenantCipher(KeyProvider keys, SubjectKeyStore store) {
        this(keys, store, Duration.ofSeconds(60), Clock.systemUTC());
    }

    public TenantCipher(KeyProvider keys, SubjectKeyStore store, Duration cacheTtl, Clock clock) {
        this(keys, store, cacheTtl, clock, TenantKeyPolicy.ALLOW_ALL);
    }

    /** @param policy which tenants without a key may get one ({@link TenantKeyPolicy#ALLOW_ALL} by default) */
    public TenantCipher(KeyProvider keys, SubjectKeyStore store, Duration cacheTtl, Clock clock,
                        TenantKeyPolicy policy) {
        java.util.Objects.requireNonNull(policy, "policy");
        this.keyring = new Keyring(keys, store, "tenant", cacheTtl, clock, TenantKeyMissingException::new,
                policy::mayCreateKey, owner -> new TenantNotAllowedException());
    }

    public String encrypt(String tenantId, String plaintext, String context) {
        return CriptaObservers.observe("tenant", "encrypt", () -> plaintext == null ? null
                : TEXT_PREFIX + B64.encodeToString(seal(tenantId, plaintext.getBytes(StandardCharsets.UTF_8), context)));
    }

    public String decrypt(String tenantId, String stored, String context) {
        return CriptaObservers.observe("tenant", "decrypt", () -> {
            if (stored == null) {
                return null;
            }
            if (!isTenantValue(stored)) {
                throw new CriptaException("Value for context '" + context + "' is not in cripta tenant format");
            }
            byte[] ct;
            try {
                ct = B64D.decode(stored.substring(TEXT_PREFIX.length()));
            } catch (IllegalArgumentException e) {
                throw failed(context);
            }
            return new String(open(tenantId, ct, context), StandardCharsets.UTF_8);
        });
    }

    public byte[] encryptBytes(String tenantId, byte[] plaintext, String context) {
        return CriptaObservers.observe("tenant", "encrypt", () -> {
            if (plaintext == null) {
                return null;
            }
            byte[] ct = seal(tenantId, plaintext, context);
            return ByteBuffer.allocate(1 + ct.length).put(BINARY_VERSION).put(ct).array();
        });
    }

    public byte[] decryptBytes(String tenantId, byte[] stored, String context) {
        return CriptaObservers.observe("tenant", "decrypt", () -> {
            if (stored == null) {
                return null;
            }
            if (!isTenantValue(stored)) {
                throw new CriptaException("Value for context '" + context + "' is not in cripta tenant format");
            }
            return open(tenantId, Arrays.copyOfRange(stored, 1, stored.length), context);
        });
    }

    /**
     * Gives the tenant a new primary key. Existing values still decrypt; re-encrypt them with
     * {@link ColumnMigrator#reencryptTenantValues} to stop depending on the old key.
     */
    public void rotate(String tenantId) {
        keyring.rotate(tenantId);
    }

    /**
     * Keeps only the tenant's primary key and returns how many older keys were removed. Each {@link #rotate} adds a
     * key, so this is what lets a tenant be rotated again and again. <strong>Irreversible:</strong> values still
     * under a removed key become unreadable, so first re-encrypt every value of the tenant, in every place that
     * stores them ({@link ColumnMigrator#reencryptTenantValues}; with Hibernate, the tenant rotation job).
     * <p>
     * In a cluster that is not enough: another node may still encrypt with a key it cached before the rotation, and
     * those writes would become unreadable. Pause the tenant's writes and rotations, let in-flight requests finish,
     * make sure no node caches an older key (wait for the cache TTL, {@link #evict} on every node, or restart), run
     * a final re-encryption, and only then call this. If the tenant is rotated while this runs, nothing is removed
     * and it throws {@link CriptaException}: re-encrypt again before retrying.
     */
    public int removeOlderKeys(String tenantId) {
        return keyring.removeOlderKeys(tenantId);
    }

    /** True if the value was encrypted with the tenant's current primary key. False for a malformed value. */
    public boolean usesPrimaryKey(String tenantId, String stored) {
        if (!isTenantValue(stored)) {
            return false;
        }
        byte[] ct = Primitives.decodeOrNull(B64D, stored.substring(TEXT_PREFIX.length()));
        return ct != null && keyring.usesPrimaryKey(tenantId, ct, 0);
    }

    public boolean usesPrimaryKey(String tenantId, byte[] stored) {
        return isTenantValue(stored) && keyring.usesPrimaryKey(tenantId, stored, 1);
    }

    /** Re-wraps tenant keys with the current application AEAD key; returns how many changed. */
    public long rewrapKeys() {
        return keyring.rewrapAll(500);
    }

    public KeyWrapStatus keyWrapStatus() {
        return keyring.wrapStatus(500);
    }

    /**
     * Deletes the tenant's key: all its values become unreadable. Irreversible. Other nodes keep the key cached until
     * their cache expires ({@code cacheTtl}) or they call {@link #evict}.
     */
    public boolean forget(String tenantId) {
        return keyring.delete(tenantId);
    }

    /**
     * Drops this node's cached key of the tenant, so a {@link #forget} or {@link #rotate} done on another node takes
     * effect here at once, for example on a "tenant forgotten" message. Changes nothing in the store.
     */
    public void evict(String tenantId) {
        keyring.evict(tenantId);
    }

    public static boolean isTenantValue(String stored) {
        return stored != null && stored.startsWith(TEXT_PREFIX);
    }

    public static boolean isTenantValue(byte[] stored) {
        return stored != null && stored.length > 1 && stored[0] == BINARY_VERSION;
    }

    private byte[] seal(String tenantId, byte[] plaintext, String context) {
        try {
            return keyring.aead(keyring.requireOwner(tenantId), true)
                    .encrypt(plaintext, keyring.associatedData(tenantId, context));
        } catch (GeneralSecurityException e) {
            throw new CriptaException("Encryption failed for context '" + context + "'", e);
        }
    }

    private byte[] open(String tenantId, byte[] ciphertext, String context) {
        try {
            return keyring.aead(keyring.requireOwner(tenantId), false)
                    .decrypt(ciphertext, keyring.associatedData(tenantId, context));
        } catch (GeneralSecurityException e) {
            throw failed(context);
        }
    }

    private static CriptaException failed(String context) {
        return new CriptaException("Decryption failed for context '" + context
                + "' (wrong tenant, wrong context or tampered value)");
    }

    @Override
    public String toString() {
        return "TenantCipher[keys=hidden]";
    }
}
