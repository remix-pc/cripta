package io.github.remixpc.cripta.r2dbc;

import io.github.remixpc.cripta.FieldCipher;
import io.github.remixpc.cripta.TenantCipher;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.context.annotation.Bean;
import org.springframework.data.r2dbc.mapping.event.BeforeConvertCallback;

/** Registers {@link CriptaR2dbcCallbacks} when Spring Data R2DBC and a {@link FieldCipher} (cripta starter) are present. */
@AutoConfiguration(afterName = "io.github.remixpc.cripta.spring.CriptaAutoConfiguration")
@ConditionalOnClass(BeforeConvertCallback.class)
@ConditionalOnBean(FieldCipher.class)
public class CriptaR2dbcAutoConfiguration {
    /** The callbacks, with tenant keys when a {@link TenantCipher} bean exists. */
    @Bean
    @ConditionalOnMissingBean
    public CriptaR2dbcCallbacks criptaR2dbcCallbacks(FieldCipher fields, ObjectProvider<TenantCipher> tenants) {
        return new CriptaR2dbcCallbacks(fields, tenants.getIfAvailable());
    }
}
