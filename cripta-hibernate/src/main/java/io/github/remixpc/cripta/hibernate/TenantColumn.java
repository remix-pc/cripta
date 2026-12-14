package io.github.remixpc.cripta.hibernate;

import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;

/**
 * Marks the field holding the tenant id when the entity does not use Hibernate's {@code @TenantId}. cripta needs it
 * only to re-encrypt one tenant's rows after rotating that tenant's key.
 */
@Retention(RetentionPolicy.RUNTIME)
@Target(ElementType.FIELD)
public @interface TenantColumn {
}
