package io.github.remixpc.cripta.e2ee;

import com.google.crypto.tink.KeysetHandle;
import com.google.crypto.tink.TinkJsonProtoKeysetFormat;
import com.google.crypto.tink.hybrid.HybridConfig;
import com.google.crypto.tink.signature.SignatureConfig;
import java.security.GeneralSecurityException;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;

/** Provision only from a trusted source. Use a fresh UUID for each new device key. */
public final class DeviceDirectory {
    private final transient ConcurrentHashMap<UUID, KeysetHandle> keys = new ConcurrentHashMap<>();
    private final transient java.util.Set<UUID> revoked = ConcurrentHashMap.newKeySet();

    private final transient javax.sql.DataSource revocations;

    public DeviceDirectory() throws GeneralSecurityException {
        this(null);
    }

    /** With a shared store, every operation checks revocations, even after a restart. */
    public DeviceDirectory(javax.sql.DataSource revocations) throws GeneralSecurityException {
        this.revocations = revocations;
        HybridConfig.register();
        SignatureConfig.register();
    }

    public synchronized void enroll(UUID id, KeysetHandle publicKeys) throws GeneralSecurityException {
        TinkJsonProtoKeysetFormat.serializeKeysetWithoutSecret(publicKeys);
        if (isRevoked(id) || keys.putIfAbsent(id, publicKeys) != null) {
            throw new GeneralSecurityException("Device identifier already used");
        }
    }

    private boolean isRevoked(UUID id) throws GeneralSecurityException {
        if (revoked.contains(id)) return true;
        if (revocations == null) return false;
        try (var c = revocations.getConnection();
             var query = c.prepareStatement("SELECT 1 FROM cripta_revoked WHERE device_id = ?")) {
            if (!c.getAutoCommit()) throw new GeneralSecurityException("Requires independent autocommit");
            query.setString(1, id.toString());
            try (var rows = query.executeQuery()) {
                return rows.next();
            }
        } catch (java.sql.SQLException ignored) {
            throw new GeneralSecurityException("Device status unavailable");
        }
    }

    public synchronized void revoke(UUID id) throws GeneralSecurityException {
        revoked.add(id);
        keys.remove(id);
        if (revocations == null) return;
        try (var c = revocations.getConnection();
             var insert = c.prepareStatement("INSERT INTO cripta_revoked(device_id) VALUES (?)")) {
            if (!c.getAutoCommit()) throw new GeneralSecurityException("Requires independent autocommit");
            insert.setString(1, id.toString());
            insert.executeUpdate();
        } catch (java.sql.SQLException ignored) {
            throw new GeneralSecurityException("Could not persist revocation");
        }
    }

    KeysetHandle require(UUID id) throws GeneralSecurityException {
        var key = keys.get(id);
        if (key == null || isRevoked(id)) throw new GeneralSecurityException("Device unavailable");
        return key;
    }

    void checkOwner(UUID id, KeysetHandle privateKeys) throws GeneralSecurityException {
        if (!TinkJsonProtoKeysetFormat.serializeKeysetWithoutSecret(privateKeys.getPublicKeysetHandle())
                .equals(TinkJsonProtoKeysetFormat.serializeKeysetWithoutSecret(require(id)))) {
            throw new GeneralSecurityException("Device key mismatch");
        }
    }
}
