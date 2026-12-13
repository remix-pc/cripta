package io.github.remixpc.cripta.spring;

import com.google.crypto.tink.Aead;
import com.google.crypto.tink.KeysetHandle;
import io.github.remixpc.cripta.CriptaException;
import io.github.remixpc.cripta.FieldCipher;
import io.github.remixpc.cripta.KeyProvider;
import io.github.remixpc.cripta.Keysets;
import io.github.remixpc.cripta.MasterKey;
import io.github.remixpc.cripta.Purpose;
import io.github.remixpc.cripta.StaticKeyProvider;
import io.github.remixpc.cripta.hibernate.CriptaRegistry;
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
 * Creates the {@link KeyProvider} and {@link FieldCipher} from {@link CriptaProperties} and wires them into
 * Hibernate's {@code @Encrypted}. Fails at startup if keys are missing or unsafe.
 */
@AutoConfiguration(beforeName = "org.springframework.boot.hibernate.autoconfigure.HibernateJpaAutoConfiguration")
@EnableConfigurationProperties(CriptaProperties.class)
public class CriptaAutoConfiguration {

    @Bean
    @ConditionalOnMissingBean
    public KeyProvider criptaKeyProvider(CriptaProperties properties, Environment env) {
        String master = firstNonBlank(properties.getMasterKey(), env.getProperty("CRIPTA_MASTER_KEY"));
        Aead masterKey = master == null ? null : MasterKey.fromBase64(master);
        String json = firstNonBlank(properties.getKeysets().getAead(), readFile(properties.getKeysets().getAeadFile()),
                env.getProperty(Purpose.AEAD.envName()));
        if (json == null) {
            throw new CriptaException("cripta: no AEAD keyset configured. Set cripta.keysets.aead, "
                    + "cripta.keysets.aead-file or " + Purpose.AEAD.envName() + ".");
        }
        KeysetHandle aead = Keysets.fromJson(json, Purpose.AEAD, masterKey, properties.isAllowCleartextKeyset());
        return StaticKeyProvider.builder().keyset(Purpose.AEAD, aead).build();
    }

    @Bean
    @ConditionalOnMissingBean
    public FieldCipher criptaFieldCipher(KeyProvider keyProvider) {
        FieldCipher cipher = new FieldCipher(keyProvider);
        CriptaRegistry.register(cipher);
        return cipher;
    }

    /** Makes sure the cipher is registered before Hibernate builds the EntityManagerFactory. */
    @Configuration(proxyBeanMethods = false)
    @ConditionalOnClass(HibernatePropertiesCustomizer.class)
    static class CriptaHibernateConfiguration {
        @Bean
        HibernatePropertiesCustomizer criptaHibernatePropertiesCustomizer(FieldCipher fieldCipher) {
            CriptaRegistry.register(fieldCipher);
            return properties -> {
            };
        }
    }

    /** {@code /actuator/health/cripta}: keys loaded and a working encrypt/decrypt. Never exposes key material. */
    @Configuration(proxyBeanMethods = false)
    @ConditionalOnClass(HealthIndicator.class)
    static class CriptaHealthConfiguration {
        @Bean
        @ConditionalOnMissingBean(name = "criptaHealthIndicator")
        HealthIndicator criptaHealthIndicator(KeyProvider keyProvider, FieldCipher fieldCipher) {
            return () -> {
                KeysetHandle aead = keyProvider.keyset(Purpose.AEAD);
                boolean selfTest = "ok".equals(fieldCipher.decrypt(fieldCipher.encrypt("ok", "cripta.health"),
                        "cripta.health"));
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
            throw new CriptaException("cripta: could not read keyset file " + path, e);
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
