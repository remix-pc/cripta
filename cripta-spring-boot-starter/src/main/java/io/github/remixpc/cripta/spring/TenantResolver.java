package io.github.remixpc.cripta.spring;

/**
 * Supplies the current tenant for tenant keys ({@code cripta.tenants.enabled=true}) when the app does not use
 * Hibernate multi-tenancy, for example from the security context. Without this bean, {@code CriptaTenant.run(...)}
 * sets the tenant per thread.
 */
@FunctionalInterface
public interface TenantResolver {
    /** The current tenant id, or null if there is none. */
    String currentTenant();
}
