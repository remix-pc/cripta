package io.github.remixpc.cripta.jdbc;

import io.github.remixpc.cripta.FieldCipher;
import io.github.remixpc.cripta.TenantCipher;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.context.annotation.Bean;
import org.springframework.data.relational.core.mapping.event.BeforeConvertCallback;

/** Registers {@link CriptaJdbcCallbacks} when Spring Data JDBC and a {@link FieldCipher} (cripta starter) are present. */
@AutoConfiguration(afterName = "io.github.remixpc.cripta.spring.CriptaAutoConfiguration")
@ConditionalOnClass(BeforeConvertCallback.class)
@ConditionalOnBean(FieldCipher.class)
public class CriptaJdbcAutoConfiguration {
    /** The callbacks, with tenant keys when a {@link TenantCipher} bean exists. */
    @Bean
    @ConditionalOnMissingBean
    public CriptaJdbcCallbacks criptaJdbcCallbacks(FieldCipher fields, ObjectProvider<TenantCipher> tenants) {
        return new CriptaJdbcCallbacks(fields, tenants.getIfAvailable());
    }
}
