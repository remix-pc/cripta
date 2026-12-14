package io.github.remixpc.cripta.quarkus;

import com.google.crypto.tink.Aead;
import io.github.remixpc.cripta.BlindIndexer;
import io.github.remixpc.cripta.CriptaException;
import io.github.remixpc.cripta.DeterministicCipher;
import io.github.remixpc.cripta.FieldCipher;
import io.github.remixpc.cripta.KeyProvider;
import io.github.remixpc.cripta.Keysets;
import io.github.remixpc.cripta.MasterKey;
import io.github.remixpc.cripta.PasswordHasher;
import io.github.remixpc.cripta.Purpose;
import io.github.remixpc.cripta.RowTagger;
import io.github.remixpc.cripta.StaticKeyProvider;
import io.github.remixpc.cripta.StreamCipher;
import io.github.remixpc.cripta.TokenService;
import jakarta.enterprise.inject.Produces;
import jakarta.inject.Singleton;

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
        for (Purpose purpose : Purpose.values()) {
            String json = first(keyset(config.keysets(), purpose), purpose.envName());
            if (json != null) {
                builder.keyset(purpose, Keysets.fromJson(json, purpose, masterKey, config.allowCleartextKeyset()));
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
