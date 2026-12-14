package io.github.remixpc.cripta.quarkus;

import io.quarkus.runtime.annotations.ConfigPhase;
import io.quarkus.runtime.annotations.ConfigRoot;
import io.smallrye.config.ConfigMapping;
import io.smallrye.config.WithDefault;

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

    /** The keysets, one per purpose. */
    Keysets keysets();

    /** Argon2id parameters of {@code PasswordHasher}. */
    Password password();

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
