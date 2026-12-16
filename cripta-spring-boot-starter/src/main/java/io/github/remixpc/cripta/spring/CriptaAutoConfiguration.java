package io.github.remixpc.cripta.spring;

import com.google.crypto.tink.Aead;
import com.google.crypto.tink.KeysetHandle;
import io.github.remixpc.cripta.BlindIndexer;
import io.github.remixpc.cripta.ColumnMigrator;
import io.github.remixpc.cripta.JdbcSubjectKeyStore;
import io.github.remixpc.cripta.SubjectCipher;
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
import io.github.remixpc.cripta.hibernate.CriptaRegistry;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBooleanProperty;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.health.contributor.Health;
import org.springframework.boot.health.contributor.HealthIndicator;
import org.springframework.boot.hibernate.autoconfigure.HibernatePropertiesCustomizer;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Conditional;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.env.Environment;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import javax.sql.DataSource;

/**
 * Creates the key provider and every cripta service from {@link CriptaProperties}, and wires them into Hibernate's
 * {@code @Encrypted} and {@code @BlindIndex}. The AEAD keyset is required; the others enable their features.
 * Fails at startup if keys are missing or unsafe.
 */
@AutoConfiguration(beforeName = "org.springframework.boot.hibernate.autoconfigure.HibernateJpaAutoConfiguration",
        afterName = "org.springframework.boot.jdbc.autoconfigure.DataSourceAutoConfiguration")
@EnableConfigurationProperties(CriptaProperties.class)
public class CriptaAutoConfiguration {

    @Bean
    @ConditionalOnMissingBean
    public KeyProvider criptaKeyProvider(CriptaProperties properties, Environment env) {
        String kms = firstNonBlank(properties.getKmsUri(), env.getProperty("CRIPTA_KMS_URI"));
        String master = firstNonBlank(properties.getMasterKey(), env.getProperty("CRIPTA_MASTER_KEY"));
        Aead masterKey = kms != null ? MasterKey.fromKms(kms) : master == null ? null : MasterKey.fromBase64(master);
        StaticKeyProvider.Builder builder = StaticKeyProvider.builder();
        boolean allowNonstandard = properties.isAllowNonstandardKeysets()
                || Boolean.parseBoolean(env.getProperty("CRIPTA_ALLOW_NONSTANDARD_KEYSETS"));
        for (Purpose purpose : Purpose.values()) {
            String json = firstNonBlank(properties.getKeysets().json(purpose),
                    readFile(properties.getKeysets().file(purpose)), env.getProperty(purpose.envName()));
            if (json != null) {
                builder.keyset(purpose, Keysets.fromJson(json, purpose, masterKey, properties.isAllowCleartextKeyset(),
                        allowNonstandard));
            } else if (purpose == Purpose.AEAD) {
                throw new CriptaException("cripta: no AEAD keyset configured. Set cripta.keysets.aead, "
                        + "cripta.keysets.aead-file or " + Purpose.AEAD.envName() + ".");
            }
        }
        return builder.build();
    }

    @Bean
    @ConditionalOnMissingBean
    public FieldCipher criptaFieldCipher(KeyProvider keyProvider) {
        FieldCipher cipher = new FieldCipher(keyProvider);
        CriptaRegistry.register(cipher);
        return cipher;
    }

    @Bean
    @ConditionalOnMissingBean
    @Conditional(OnKeysetCondition.Daead.class)
    public DeterministicCipher criptaDeterministicCipher(KeyProvider keyProvider) {
        DeterministicCipher cipher = new DeterministicCipher(keyProvider);
        CriptaRegistry.register(cipher);
        return cipher;
    }

    @Bean
    @ConditionalOnMissingBean
    @Conditional(OnKeysetCondition.Mac.class)
    public BlindIndexer criptaBlindIndexer(KeyProvider keyProvider) {
        BlindIndexer indexer = new BlindIndexer(keyProvider);
        CriptaRegistry.register(indexer);
        return indexer;
    }

    @Bean
    @ConditionalOnMissingBean
    @Conditional(OnKeysetCondition.Mac.class)
    public RowTagger criptaRowTagger(KeyProvider keyProvider) {
        RowTagger tagger = new RowTagger(keyProvider);
        CriptaRegistry.register(tagger);
        return tagger;
    }

    @Bean
    @ConditionalOnMissingBean
    @Conditional(OnKeysetCondition.Streaming.class)
    public StreamCipher criptaStreamCipher(KeyProvider keyProvider) {
        return new StreamCipher(keyProvider);
    }

    @Bean
    @ConditionalOnMissingBean
    public TokenService criptaTokenService(KeyProvider keyProvider) {
        return new TokenService(keyProvider);
    }

    @Bean
    @ConditionalOnMissingBean
    public PasswordHasher criptaPasswordHasher(CriptaProperties properties, Environment env) {
        CriptaProperties.PasswordSettings p = properties.getPassword();
        String pepper = firstNonBlank(p.getPepper(), env.getProperty("CRIPTA_PASSWORD_PEPPER"));
        return new PasswordHasher(new PasswordHasher.Params(p.getMemoryKib(), p.getIterations(), p.getParallelism(),
                32), pepper);
    }

    /** /actuator/cripta: key rotation status and background re-encryption. */
    @Configuration(proxyBeanMethods = false)
    @ConditionalOnClass(name = "org.springframework.boot.actuate.endpoint.annotation.Endpoint")
    @ConditionalOnBean(DataSource.class)
    static class Actuator {
        @Bean
        @ConditionalOnMissingBean
        @org.springframework.boot.actuate.autoconfigure.endpoint.condition.ConditionalOnAvailableEndpoint
        public io.github.remixpc.cripta.spring.rotation.CriptaEndpoint criptaEndpoint(
                io.github.remixpc.cripta.spring.rotation.RotationService rotation) {
            return new io.github.remixpc.cripta.spring.rotation.CriptaEndpoint(rotation);
        }
    }

    /** Counts every operation in Micrometer as cripta.operations{primitive, operation, outcome}. */
    @Configuration(proxyBeanMethods = false)
    @ConditionalOnClass(name = "io.micrometer.core.instrument.MeterRegistry")
    static class Metrics {
        @Bean
        org.springframework.beans.factory.SmartInitializingSingleton criptaMetricsObserver(
                ObjectProvider<io.micrometer.core.instrument.MeterRegistry> registries) {
            return () -> registries.ifAvailable(registry -> {
                java.util.Map<String, io.micrometer.core.instrument.Counter> counters =
                        new java.util.concurrent.ConcurrentHashMap<>();
                io.github.remixpc.cripta.CriptaObservers.register((primitive, operation, success) -> counters
                        .computeIfAbsent(primitive + "|" + operation + "|" + success, k -> io.micrometer.core.instrument
                                .Counter.builder("cripta.operations")
                                .description("cripta cryptographic operations")
                                .tag("primitive", primitive).tag("operation", operation)
                                .tag("outcome", success ? "success" : "failure")
                                .register(registry))
                        .increment());
            });
        }
    }

    /** {@code @JsonEncrypted} in every JsonMapper Spring Boot builds. */
    @Configuration(proxyBeanMethods = false)
    @ConditionalOnClass(name = "io.github.remixpc.cripta.jackson.CriptaJacksonModule")
    static class Jackson {
        @Bean
        @ConditionalOnMissingBean
        public io.github.remixpc.cripta.jackson.CriptaJacksonModule criptaJacksonModule(FieldCipher cipher,
                CriptaProperties properties) {
            return new io.github.remixpc.cripta.jackson.CriptaJacksonModule(cipher,
                    properties.getJson().isAcceptLegacyContext());
        }
    }

    /** {@code @JsonEncrypted} for apps that still use Jackson 2 (com.fasterxml). */
    @Configuration(proxyBeanMethods = false)
    @ConditionalOnClass(name = "io.github.remixpc.cripta.jackson2.CriptaJackson2Module")
    static class Jackson2 {
        @Bean
        @ConditionalOnMissingBean
        public io.github.remixpc.cripta.jackson2.CriptaJackson2Module criptaJackson2Module(FieldCipher cipher,
                CriptaProperties properties) {
            return new io.github.remixpc.cripta.jackson2.CriptaJackson2Module(cipher,
                    properties.getJson().isAcceptLegacyContext());
        }
    }

    /** Derived queries such as findByEmail(x) search the blind index of email. */
    @Configuration(proxyBeanMethods = false)
    @ConditionalOnClass(name = "org.springframework.data.jpa.repository.support.JpaRepositoryFactoryBean")
    @ConditionalOnBooleanProperty(name = "cripta.repositories.blind-index-queries", matchIfMissing = true)
    static class Repositories {
        @Bean
        static io.github.remixpc.cripta.spring.data.BlindIndexRepositoryPostProcessor criptaBlindIndexRepositoryPostProcessor(
                org.springframework.beans.factory.BeanFactory beanFactory) {
            return new io.github.remixpc.cripta.spring.data.BlindIndexRepositoryPostProcessor(beanFactory);
        }
    }

    /** Database jobs and per-person keys; need a DataSource. */
    @Configuration(proxyBeanMethods = false)
    @ConditionalOnClass(DataSource.class)
    @ConditionalOnBean(DataSource.class)
    static class Jdbc {
        /** Re-encrypt and reindex jobs; call from an admin endpoint or a one-off runner after a rotation. */
        @Bean
        @ConditionalOnMissingBean
        public ColumnMigrator criptaColumnMigrator(DataSource dataSource, FieldCipher fieldCipher, CriptaProperties properties,
                                                   ObjectProvider<DeterministicCipher> deterministic,
                                                   ObjectProvider<BlindIndexer> blindIndexer) {
            return new ColumnMigrator(dataSource::getConnection, fieldCipher, deterministic.getIfAvailable(),
                    blindIndexer.getIfAvailable(), properties.getRotation().getBatchSize());
        }

        @Bean
        @ConditionalOnMissingBean
        public io.github.remixpc.cripta.spring.rotation.RotationService criptaRotationService(ColumnMigrator migrator,
                KeyProvider keys, CriptaProperties properties,
                ObjectProvider<io.github.remixpc.cripta.TenantCipher> tenants, ObjectProvider<SubjectCipher> subjects) {
            return new io.github.remixpc.cripta.spring.rotation.RotationService(migrator, keys,
                    properties.getRotation(), Clock.systemUTC())
                    .ownerKeys(tenants.getIfAvailable(), subjects.getIfAvailable());
        }

        /** Starts the background re-encryption when the app is ready, if cripta.rotation.reencrypt-on-startup=true. */
        @Bean
        @ConditionalOnBooleanProperty("cripta.rotation.reencrypt-on-startup")
        public org.springframework.context.ApplicationListener<org.springframework.boot.context.event.ApplicationReadyEvent>
                criptaReencryptOnStartup(io.github.remixpc.cripta.spring.rotation.RotationService rotation) {
            return event -> rotation.startReencrypt();
        }

        @Bean
        @ConditionalOnMissingBean
        @ConditionalOnBooleanProperty("cripta.subjects.enabled")
        public SubjectCipher criptaSubjectCipher(DataSource dataSource, KeyProvider keys, CriptaProperties properties) {
            CriptaProperties.SubjectSettings s = properties.getSubjects();
            JdbcSubjectKeyStore store = new JdbcSubjectKeyStore(dataSource::getConnection, s.getTable());
            if (s.isCreateTable()) {
                store.createTableIfMissing();
            }
            return new SubjectCipher(keys, store, s.getCacheTtl(), Clock.systemUTC());
        }

        @Bean
        @ConditionalOnMissingBean
        @ConditionalOnBooleanProperty("cripta.tenants.enabled")
        public io.github.remixpc.cripta.TenantCipher criptaTenantCipher(DataSource dataSource, KeyProvider keys,
                CriptaProperties properties, ObjectProvider<io.github.remixpc.cripta.TenantKeyPolicy> policy) {
            CriptaProperties.TenantSettings t = properties.getTenants();
            JdbcSubjectKeyStore store = new JdbcSubjectKeyStore(dataSource::getConnection, t.getTable());
            if (t.isCreateTable()) {
                store.createTableIfMissing();
            }
            return new io.github.remixpc.cripta.TenantCipher(keys, store, t.getCacheTtl(), Clock.systemUTC(),
                    policy.getIfAvailable(() -> io.github.remixpc.cripta.TenantKeyPolicy.ALLOW_ALL));
        }
    }

    /** Makes sure the ciphers are registered before Hibernate builds the EntityManagerFactory. */
    @Configuration(proxyBeanMethods = false)
    @ConditionalOnClass(HibernatePropertiesCustomizer.class)
    static class CriptaHibernateConfiguration {
        @Bean
        HibernatePropertiesCustomizer criptaHibernatePropertiesCustomizer(FieldCipher fieldCipher,
                ObjectProvider<DeterministicCipher> deterministic, ObjectProvider<BlindIndexer> blindIndexer,
                ObjectProvider<RowTagger> rowTagger, ObjectProvider<io.github.remixpc.cripta.TenantCipher> tenants,
                ObjectProvider<TenantResolver> tenantResolver, CriptaProperties criptaProperties) {
            CriptaRegistry.register(fieldCipher);
            deterministic.ifAvailable(CriptaRegistry::register);
            blindIndexer.ifAvailable(CriptaRegistry::register);
            rowTagger.ifAvailable(CriptaRegistry::register);
            CriptaRegistry.register(tenants.getIfAvailable());
            CriptaRegistry.setTenantStrict(criptaProperties.getTenants().isStrict());
            tenantResolver.ifAvailable(r -> io.github.remixpc.cripta.CriptaTenant.setResolver(r::currentTenant));
            return properties -> {
            };
        }
    }

    /**
     * {@code cripta.audit.enabled=true}: events go to a {@code CriptaAudit.Sink} bean, or else to the
     * {@code cripta.audit} logger. The principal comes from Spring Security when it is present.
     */
    @Configuration(proxyBeanMethods = false)
    @ConditionalOnBooleanProperty("cripta.audit.enabled")
    static class Audit {
        @Bean
        org.springframework.beans.factory.SmartInitializingSingleton criptaAudit(
                ObjectProvider<io.github.remixpc.cripta.CriptaAudit.Sink> sink, CriptaProperties properties) {
            return () -> {
                org.slf4j.Logger log = org.slf4j.LoggerFactory.getLogger(properties.getAudit().getLogger());
                io.github.remixpc.cripta.CriptaAudit.setSink(sink.getIfAvailable(() -> e -> log.info(
                        "action={} entity={} id={} fields={} tenant={} principal={}", e.action(), e.entity(), e.id(),
                        e.fields(), e.tenant(), e.principal())));
                if (org.springframework.util.ClassUtils.isPresent(
                        "org.springframework.security.core.context.SecurityContextHolder", null)) {
                    io.github.remixpc.cripta.CriptaAudit.setPrincipal(SecurityPrincipal::current);
                }
            };
        }
    }

    /** Complex {@code @Encrypted} types are written with the application's own JsonMapper. */
    @Configuration(proxyBeanMethods = false)
    @ConditionalOnClass(name = {"tools.jackson.databind.json.JsonMapper",
            "org.springframework.boot.hibernate.autoconfigure.HibernatePropertiesCustomizer"})
    static class CriptaHibernateJson {
        @Bean
        HibernatePropertiesCustomizer criptaHibernateJsonMapper(
                ObjectProvider<tools.jackson.databind.json.JsonMapper> mapper) {
            mapper.ifAvailable(CriptaRegistry::registerJsonMapper);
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
                boolean selfTest = "ok".equals(fieldCipher.decrypt(fieldCipher.encrypt("ok", "cripta.health"),
                        "cripta.health"));
                Health.Builder health = selfTest ? Health.up() : Health.down();
                for (Purpose purpose : Purpose.values()) {
                    if (keyProvider.has(purpose)) {
                        KeysetHandle handle = keyProvider.keyset(purpose);
                        String name = purpose.name().toLowerCase();
                        health.withDetail(name + "Keys", handle.size())
                                .withDetail(name + "PrimaryKeyId", handle.getPrimary().getId());
                    }
                }
                return health.build();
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
