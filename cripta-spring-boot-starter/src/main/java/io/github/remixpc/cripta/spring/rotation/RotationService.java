package io.github.remixpc.cripta.spring.rotation;

import io.github.remixpc.cripta.ColumnMigrator;
import io.github.remixpc.cripta.KeyProvider;
import io.github.remixpc.cripta.SubjectCipher;
import io.github.remixpc.cripta.TenantCipher;
import io.github.remixpc.cripta.hibernate.rotation.CriptaRotation;
import io.github.remixpc.cripta.spring.CriptaProperties;

import java.time.Clock;

/**
 * {@link CriptaRotation} configured from {@code cripta.rotation.*}: shows where every {@code @Encrypted} column
 * stands after a key rotation, and re-encrypts or reindexes in the background while the application keeps running.
 */
public class RotationService extends CriptaRotation {
    public RotationService(ColumnMigrator migrator, KeyProvider keys, CriptaProperties.RotationSettings settings,
                           Clock clock) {
        super(migrator, keys, new Settings(settings.getPause(), settings.isFromPlaintext(), settings.getStatusCacheTtl()),
                clock);
    }

    @Override
    public RotationService ownerKeys(TenantCipher tenants, SubjectCipher subjects) {
        super.ownerKeys(tenants, subjects);
        return this;
    }
}
