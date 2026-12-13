package io.github.remixpc.cofre.spring;

import com.google.crypto.tink.Aead;
import com.google.crypto.tink.KeysetHandle;
import io.github.remixpc.cofre.CofreException;
import io.github.remixpc.cofre.FieldCipher;
import io.github.remixpc.cofre.KeyProvider;
import io.github.remixpc.cofre.Keysets;
import io.github.remixpc.cofre.MasterKey;
import io.github.remixpc.cofre.Purpose;
import io.github.remixpc.cofre.StaticKeyProvider;
import io.github.remixpc.cofre.hibernate.CofreRegistry;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.health.contributor.Health;
import org.springframework.boot.health.contributor.HealthIndicator;
import org.springframework.boot.hibernate.autoconfigure.HibernatePropertiesCustomizer;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.env.Environment;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;

/**
 * Creates the {@link KeyProvider} and {@link FieldCipher} from {@link CofreProperties} and wires them into
 * Hibernate's {@code @Encrypted}. Fails at startup if keys are missing or unsafe.
 */
@AutoConfiguration(beforeName = "org.springframework.boot.hibernate.autoconfigure.HibernateJpaAutoConfiguration")
@EnableConfigurationProperties(CofreProperties.class)
public class CofreAutoConfiguration {

    @Bean
    @ConditionalOnMissingBean
    public KeyProvider cofreKeyProvider(CofreProperties properties, Environment env) {
        String master = firstNonBlank(properties.getMasterKey(), env.getProperty("COFRE_MASTER_KEY"));
        Aead masterKey = master == null ? null : MasterKey.fromBase64(master);
        String json = firstNonBlank(properties.getKeysets().getAead(), readFile(properties.getKeysets().getAeadFile()),
                env.getProperty(Purpose.AEAD.envName()));
        if (json == null) {
            throw new CofreException("cofre: no AEAD keyset configured. Set cofre.keysets.aead, "
                    + "cofre.keysets.aead-file or " + Purpose.AEAD.envName() + ".");
        }
        KeysetHandle aead = Keysets.fromJson(json, Purpose.AEAD, masterKey, properties.isAllowCleartextKeyset());
        return StaticKeyProvider.builder().keyset(Purpose.AEAD, aead).build();
    }

    @Bean
    @ConditionalOnMissingBean
    public FieldCipher cofreFieldCipher(KeyProvider keyProvider) {
        FieldCipher cipher = new FieldCipher(keyProvider);
        CofreRegistry.register(cipher);
        return cipher;
    }

    /** Makes sure the cipher is registered before Hibernate builds the EntityManagerFactory. */
    @Configuration(proxyBeanMethods = false)
    @ConditionalOnClass(HibernatePropertiesCustomizer.class)
    static class CofreHibernateConfiguration {
        @Bean
        HibernatePropertiesCustomizer cofreHibernatePropertiesCustomizer(FieldCipher fieldCipher) {
            CofreRegistry.register(fieldCipher);
            return properties -> {
            };
        }
    }

    /** {@code /actuator/health/cofre}: keys loaded and a working encrypt/decrypt. Never exposes key material. */
    @Configuration(proxyBeanMethods = false)
    @ConditionalOnClass(HealthIndicator.class)
    static class CofreHealthConfiguration {
        @Bean
        @ConditionalOnMissingBean(name = "cofreHealthIndicator")
        HealthIndicator cofreHealthIndicator(KeyProvider keyProvider, FieldCipher fieldCipher) {
            return () -> {
                KeysetHandle aead = keyProvider.keyset(Purpose.AEAD);
                boolean selfTest = "ok".equals(fieldCipher.decrypt(fieldCipher.encrypt("ok", "cofre.health"),
                        "cofre.health"));
                return (selfTest ? Health.up() : Health.down())
                        .withDetail("aeadKeys", aead.size())
                        .withDetail("aeadPrimaryKeyId", aead.getPrimary().getId())
                        .build();
            };
        }
    }

    private static String readFile(String path) {
        if (path == null || path.isBlank()) {
            return null;
        }
        try {
            return Files.readString(Path.of(path));
        } catch (IOException e) {
            throw new CofreException("cofre: could not read keyset file " + path, e);
        }
    }

    private static String firstNonBlank(String... values) {
        for (String value : values) {
            if (value != null && !value.isBlank()) {
                return value;
            }
        }
        return null;
    }
}
