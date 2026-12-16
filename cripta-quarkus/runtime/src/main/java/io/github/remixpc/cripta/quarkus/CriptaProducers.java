package io.github.remixpc.cripta.quarkus;

import com.google.crypto.tink.Aead;
import io.github.remixpc.cripta.BlindIndexer;
import io.github.remixpc.cripta.ColumnMigrator;
import io.github.remixpc.cripta.CriptaException;
import io.github.remixpc.cripta.DeterministicCipher;
import io.github.remixpc.cripta.FieldCipher;
import io.github.remixpc.cripta.JdbcSubjectKeyStore;
import io.github.remixpc.cripta.KeyProvider;
import io.github.remixpc.cripta.Keysets;
import io.github.remixpc.cripta.MasterKey;
import io.github.remixpc.cripta.PasswordHasher;
import io.github.remixpc.cripta.Purpose;
import io.github.remixpc.cripta.RowTagger;
import io.github.remixpc.cripta.StaticKeyProvider;
import io.github.remixpc.cripta.StreamCipher;
import io.github.remixpc.cripta.SubjectCipher;
import io.github.remixpc.cripta.TenantCipher;
import io.github.remixpc.cripta.TenantKeyPolicy;
import io.github.remixpc.cripta.TokenService;
import io.github.remixpc.cripta.hibernate.rotation.CriptaRotation;
import io.quarkus.runtime.StartupEvent;
import jakarta.enterprise.event.Observes;
import jakarta.enterprise.inject.Instance;
import jakarta.enterprise.inject.Produces;
import jakarta.inject.Singleton;

import javax.sql.DataSource;
import java.time.Clock;
import java.util.Optional;

/**
 * cripta beans for injection. Ciphers whose keyset is not configured fail with a clear message when first used.
 */
@Singleton
public class CriptaProducers {
    @Produces
    @Singleton
    KeyProvider keyProvider(CriptaConfig config) {
        String kms = first(config.kmsUri(), "CRIPTA_KMS_URI");
        String master = first(config.masterKey(), "CRIPTA_MASTER_KEY");
        Aead masterKey = kms != null ? MasterKey.fromKms(kms) : master == null ? null : MasterKey.fromBase64(master);
        StaticKeyProvider.Builder builder = StaticKeyProvider.builder();
        boolean allowNonstandard = config.allowNonstandardKeysets()
                || Boolean.parseBoolean(System.getenv("CRIPTA_ALLOW_NONSTANDARD_KEYSETS"));
        for (Purpose purpose : Purpose.values()) {
            String json = first(keyset(config.keysets(), purpose), purpose.envName());
            if (json != null) {
                builder.keyset(purpose, Keysets.fromJson(json, purpose, masterKey, config.allowCleartextKeyset(),
                        allowNonstandard));
            } else if (purpose == Purpose.AEAD) {
                throw new CriptaException("cripta: no AEAD keyset configured. Set cripta.keysets.aead or "
                        + Purpose.AEAD.envName() + ".");
            }
        }
        return builder.build();
    }

    @Produces
    @Singleton
    FieldCipher fieldCipher(KeyProvider keys) {
        return new FieldCipher(keys);
    }

    @Produces
    @Singleton
    DeterministicCipher deterministicCipher(KeyProvider keys) {
        return new DeterministicCipher(keys);
    }

    @Produces
    @Singleton
    BlindIndexer blindIndexer(KeyProvider keys) {
        return new BlindIndexer(keys);
    }

    @Produces
    @Singleton
    RowTagger rowTagger(KeyProvider keys) {
        return new RowTagger(keys);
    }

    @Produces
    @Singleton
    StreamCipher streamCipher(KeyProvider keys) {
        return new StreamCipher(keys);
    }

    @Produces
    @Singleton
    TokenService tokenService(KeyProvider keys) {
        return new TokenService(keys);
    }

    @Produces
    @Singleton
    PasswordHasher passwordHasher(CriptaConfig config) {
        CriptaConfig.Password p = config.password();
        return new PasswordHasher(new PasswordHasher.Params(p.memoryKib(), p.iterations(), p.parallelism(), 32),
                first(p.pepper(), "CRIPTA_PASSWORD_PEPPER"));
    }

    /** Re-encrypt and reindex jobs on the default datasource. */
    @Produces
    @Singleton
    ColumnMigrator columnMigrator(Instance<DataSource> dataSource, KeyProvider keys, FieldCipher fieldCipher,
                                  Instance<DeterministicCipher> deterministic, Instance<BlindIndexer> blindIndexer,
                                  CriptaConfig config) {
        return new ColumnMigrator(() -> dataSource.get().getConnection(), fieldCipher,
                keys.has(Purpose.DAEAD) ? deterministic.get() : null, keys.has(Purpose.MAC) ? blindIndexer.get() : null,
                config.rotation().batchSize());
    }

    /** Fails when {@code cripta.tenants.enabled} is false. */
    @Produces
    @Singleton
    TenantCipher tenantCipher(Instance<DataSource> dataSource, KeyProvider keys, CriptaConfig config,
                              Instance<TenantKeyPolicy> policy) {
        CriptaConfig.Tenants t = config.tenants();
        if (!t.enabled()) {
            throw new CriptaException("cripta: tenant keys are disabled. Set cripta.tenants.enabled=true.");
        }
        return new TenantCipher(keys, store(dataSource, t.table(), t.createTable()), t.cacheTtl(), Clock.systemUTC(),
                // Only a missing policy falls back; two policies fail resolution instead of disabling the check.
                policy.isUnsatisfied() ? TenantKeyPolicy.ALLOW_ALL : policy.get());
    }

    /** Fails when {@code cripta.subjects.enabled} is false. */
    @Produces
    @Singleton
    SubjectCipher subjectCipher(Instance<DataSource> dataSource, KeyProvider keys, CriptaConfig config) {
        CriptaConfig.Subjects s = config.subjects();
        if (!s.enabled()) {
            throw new CriptaException("cripta: subject keys are disabled. Set cripta.subjects.enabled=true.");
        }
        return new SubjectCipher(keys, store(dataSource, s.table(), s.createTable()), s.cacheTtl(), Clock.systemUTC());
    }

    /** Key rotation status and background jobs; re-wraps tenant and subject keys when they are enabled. */
    @Produces
    @Singleton
    CriptaRotation rotation(ColumnMigrator migrator, KeyProvider keys, CriptaConfig config,
                            Instance<TenantCipher> tenants, Instance<SubjectCipher> subjects) {
        CriptaConfig.Rotation r = config.rotation();
        return new CriptaRotation(migrator, keys,
                new CriptaRotation.Settings(r.pause(), r.fromPlaintext(), r.statusCacheTtl()), Clock.systemUTC())
                .ownerKeys(config.tenants().enabled() ? tenants.get() : null,
                        config.subjects().enabled() ? subjects.get() : null);
    }

    /** Starts the background re-encryption at startup if {@code cripta.rotation.reencrypt-on-startup} is set. */
    void reencryptOnStartup(@Observes StartupEvent event, CriptaConfig config, Instance<CriptaRotation> rotation) {
        if (config.rotation().reencryptOnStartup()) {
            rotation.get().startReencrypt();
        }
    }

    private static JdbcSubjectKeyStore store(Instance<DataSource> dataSource, String table, boolean create) {
        JdbcSubjectKeyStore store = new JdbcSubjectKeyStore(() -> dataSource.get().getConnection(), table);
        if (create) {
            store.createTableIfMissing();
        }
        return store;
    }

    private static Optional<String> keyset(CriptaConfig.Keysets keysets, Purpose purpose) {
        return switch (purpose) {
            case AEAD -> keysets.aead();
            case DAEAD -> keysets.daead();
            case MAC -> keysets.mac();
            case STREAMING -> keysets.streaming();
        };
    }

    private static String first(Optional<String> configured, String envName) {
        return configured.filter(s -> !s.isBlank()).orElseGet(() -> {
            String env = System.getenv(envName);
            return env == null || env.isBlank() ? null : env;
        });
    }
}
