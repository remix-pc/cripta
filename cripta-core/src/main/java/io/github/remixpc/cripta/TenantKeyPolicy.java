package io.github.remixpc.cripta;

/**
 * Decides whether a tenant that has no key yet may get one. {@link TenantCipher} creates a tenant's key the first
 * time it encrypts for that tenant; if the tenant id can come from a request (a header, a subdomain), anyone could
 * otherwise create keys for made-up tenants. Existing keys are not affected: a refused tenant that already has a key
 * keeps working.
 *
 * <pre>{@code
 * @Bean TenantKeyPolicy tenantKeyPolicy(TenantRepository tenants) {
 *     return tenants::existsById;
 * }
 * }</pre>
 *
 * The Spring Boot starter and the Quarkus extension use a bean of this type when there is one.
 */
@FunctionalInterface
public interface TenantKeyPolicy {
    /** Allows every tenant: the behaviour without a policy. */
    TenantKeyPolicy ALLOW_ALL = tenantId -> true;

    /** True if {@code tenantId}, which has no key yet, may get one now. */
    boolean mayCreateKey(String tenantId);
}
