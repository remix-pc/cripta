package io.github.remixpc.cripta.spring;

import io.github.remixpc.cripta.*;
import io.github.remixpc.cripta.e2ee.*;
import org.springframework.beans.factory.SmartInitializingSingleton;
import org.springframework.beans.factory.ListableBeanFactory;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.context.annotation.Condition;
import org.springframework.context.annotation.ConditionContext;
import org.springframework.context.annotation.Conditional;
import org.springframework.core.type.AnnotatedTypeMetadata;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Lazy;
import org.springframework.core.env.Environment;

@AutoConfiguration
@Conditional(StrictAutoConfiguration.StrictMode.class)
@EnableConfigurationProperties(CriptaProperties.class)
public class StrictAutoConfiguration {
    static final class StrictMode implements Condition {
        @Override
        public boolean matches(ConditionContext context, AnnotatedTypeMetadata metadata) {
            String value = context.getEnvironment().getProperty("cripta.security.strict-mode", "true");
            if ("false".equalsIgnoreCase(value)) return false;
            if ("true".equalsIgnoreCase(value)) return true;
            throw new IllegalStateException("cripta.security.strict-mode requires true or false");
        }
    }

    @Bean
    @Lazy(false)
    SmartInitializingSingleton strictBoundary(ListableBeanFactory beans, Environment env, CriptaProperties props) {
        return () -> {
            Class<?> role = switch (env.getRequiredProperty("cripta.e2ee.role")) {
                case "relay" -> Relay.class;
                case "sender" -> Sender.class;
                case "recipient" -> Recipient.class;
                default -> throw new IllegalStateException("Unknown E2EE role");
            };
            for (Class<?> type : new Class<?>[]{Sender.class, Relay.class, Recipient.class, FieldCipher.class,
                    KeyProvider.class, DeterministicCipher.class, BlindIndexer.class, ColumnMigrator.class}) {
                if (beans.getBeanNamesForType(type).length != (role == type ? 1 : 0)) {
                    throw new IllegalStateException("Strict E2EE requires only the configured role");
                }
            }
            if (role == Relay.class) {
                for (Class<?> type : new Class<?>[]{com.google.crypto.tink.HybridDecrypt.class,
                        com.google.crypto.tink.PublicKeySign.class, com.google.crypto.tink.Aead.class,
                        com.google.crypto.tink.KeysetHandle.class, SubjectCipher.class, TenantCipher.class}) {
                    if (beans.getBeanNamesForType(type).length != 0) {
                        throw new IllegalStateException("Relay requires a public device directory only");
                    }
                }
            }
            if (props.masterKey() != null || props.kmsUri() != null || props.isAllowCleartextKeyset()
                    || props.getPassword().pepper() != null || env.containsProperty("CRIPTA_PASSWORD_PEPPER")
                    || props.isAllowNonstandardKeysets() || props.getJson().isAcceptLegacyContext()
                    || props.getRotation().isFromPlaintext() || props.getRotation().isReencryptOnStartup()
                    || env.containsProperty("CRIPTA_MASTER_KEY") || env.containsProperty("CRIPTA_KMS_URI")) {
                throw new IllegalStateException("Field encryption settings forbidden in strict mode");
            }
            for (Purpose purpose : Purpose.values()) {
                if (props.getKeysets().json(purpose) != null || props.getKeysets().file(purpose) != null
                        || env.containsProperty(purpose.envName())) {
                    throw new IllegalStateException("Field keysets forbidden in strict mode");
                }
            }
        };
    }
}
