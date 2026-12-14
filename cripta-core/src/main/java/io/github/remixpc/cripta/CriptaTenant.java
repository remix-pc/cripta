package io.github.remixpc.cripta;

import java.util.concurrent.Callable;
import java.util.function.Supplier;

/**
 * The tenant of the current thread, for {@link TenantCipher} and {@code @Encrypted} with tenant keys.
 * With Hibernate multi-tenancy the session's tenant is used instead; with Spring, a {@code TenantResolver} bean can
 * supply it (for example from the security context).
 *
 * <pre>
 * CriptaTenant.run("acme", () -> repository.save(pedido));
 * </pre>
 */
public final class CriptaTenant {
    private static final ThreadLocal<String> CURRENT = new ThreadLocal<>();
    private static volatile Supplier<String> resolver = CURRENT::get;

    private CriptaTenant() {
    }

    /** The current tenant, or null. */
    public static String current() {
        return resolver.get();
    }

    /** Replaces how the current tenant is found; null restores the thread-local default. */
    public static void setResolver(Supplier<String> newResolver) {
        resolver = newResolver == null ? CURRENT::get : newResolver;
    }

    public static void run(String tenantId, Runnable body) {
        String previous = CURRENT.get();
        CURRENT.set(tenantId);
        try {
            body.run();
        } finally {
            restore(previous);
        }
    }

    public static <T> T call(String tenantId, Callable<T> body) throws Exception {
        String previous = CURRENT.get();
        CURRENT.set(tenantId);
        try {
            return body.call();
        } finally {
            restore(previous);
        }
    }

    private static void restore(String previous) {
        if (previous == null) {
            CURRENT.remove();
        } else {
            CURRENT.set(previous);
        }
    }
}
