package io.github.remixpc.cripta.quarkus;

import io.quarkus.runtime.annotations.ConfigPhase;
import io.quarkus.runtime.annotations.ConfigRoot;
import io.smallrye.config.ConfigMapping;
import io.smallrye.config.WithDefault;

import java.time.Duration;
import java.util.Optional;

/**
 * cripta settings, with the same names as in the Spring Boot starter. Keysets also fall back to the
 * {@code CRIPTA_<PURPOSE>_KEYSET} environment variables, and the master key to {@code CRIPTA_MASTER_KEY}.
 */
@ConfigMapping(prefix = "cripta")
@ConfigRoot(phase = ConfigPhase.RUN_TIME)
public interface CriptaConfig {
    /** Base64-encoded 32-byte key that encrypts the keysets. */
    Optional<String> masterKey();

    /** KMS key that encrypts the keysets, e.g. {@code aws-kms://arn:...}. Needs the matching cripta-kms-* module. */
    Optional<String> kmsUri();

    /** Accept keysets stored in cleartext. Development and tests only. */
    @WithDefault("false")
    boolean allowCleartextKeyset();

    /** Accept keys with other parameters than the ones cripta generates (e.g. AES-128). Only while migrating away. */
    @WithDefault("false")
    boolean allowNonstandardKeysets();

    /** The keysets, one per purpose. */
    Keysets keysets();

    /** Argon2id parameters of {@code PasswordHasher}. */
    Password password();

    /** One key per tenant, stored wrapped in a table. */
    Tenants tenants();

    /** One key per person (crypto-shredding), stored wrapped in a table. */
    Subjects subjects();

    /** Background re-encryption and reindex jobs ({@code CriptaRotation}). */
    Rotation rotation();

    /** Keysets as JSON, encrypted by the master key unless {@code allow-cleartext-keyset} is set. */
    interface Keysets {
        /** Required: {@code @Encrypted}. */
        Optional<String> aead();

        /** Deterministic mode. */
        Optional<String> daead();

        /** {@code @BlindIndex}, {@code @SearchIndex}, {@code @RowTag}, signed tokens. */
        Optional<String> mac();

        /** {@code StreamCipher}. */
        Optional<String> streaming();
    }

    /** Tenant keys. */
    interface Tenants {
        /** Encrypt {@code @Encrypted} values of tenant entities with the tenant's own key. */
        @WithDefault("false")
        boolean enabled();

        /** Table of wrapped tenant keys. */
        @WithDefault("cripta_tenant_key")
        String table();

        /** Create the table at startup if missing. */
        @WithDefault("true")
        boolean createTable();

        /** Fail instead of using the application key when an entity has no tenant. */
        @WithDefault("false")
        boolean strict();

        /** How long unwrapped keys stay in memory. */
        @WithDefault("5m")
        Duration cacheTtl();
    }

    /** Subject keys. */
    interface Subjects {
        /** Enable {@code SubjectCipher}. */
        @WithDefault("false")
        boolean enabled();

        /** Table of wrapped subject keys. */
        @WithDefault("cripta_subject_key")
        String table();

        /** Create the table at startup if missing. */
        @WithDefault("true")
        boolean createTable();

        /** How long unwrapped keys stay in memory. */
        @WithDefault("60s")
        Duration cacheTtl();
    }

    /** Rotation jobs. */
    interface Rotation {
        /** Start re-encrypting every column when the application starts. */
        @WithDefault("false")
        boolean reencryptOnStartup();

        /** Rows per batch. */
        @WithDefault("200")
        int batchSize();

        /** Pause between batches. */
        @WithDefault("100ms")
        Duration pause();

        /** Also encrypt values still in plaintext. */
        @WithDefault("false")
        boolean fromPlaintext();

        /** How long a column scan is reused by the status. */
        @WithDefault("5m")
        Duration statusCacheTtl();
    }

    /** Argon2id parameters; the defaults are the OWASP minimum. */
    interface Password {
        /** Memory in KiB. */
        @WithDefault("19456")
        int memoryKib();

        /** Iterations. */
        @WithDefault("2")
        int iterations();

        /** Parallelism. */
        @WithDefault("1")
        int parallelism();

        /** Secret mixed into every hash, kept outside the database. Falls back to {@code CRIPTA_PASSWORD_PEPPER}. */
        Optional<String> pepper();
    }
}
