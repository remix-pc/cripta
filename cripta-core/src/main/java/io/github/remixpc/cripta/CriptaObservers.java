package io.github.remixpc.cripta;

import java.util.function.Supplier;

/**
 * Receives one event per cryptographic operation, for metrics. The Spring Boot starter registers a Micrometer
 * observer when Micrometer is present. Events carry only names and the outcome, never values, contexts or keys.
 *
 * <p>Primitives: {@code field}, {@code deterministic}, {@code subject}, {@code row_tag}, {@code password},
 * {@code token}. Operations: {@code encrypt}, {@code decrypt}, {@code verify}.
 */
@io.github.remixpc.cripta.Experimental
public final class CriptaObservers {
    @FunctionalInterface
    public interface Observer {
        void record(String primitive, String operation, boolean success);
    }

    private static final Observer NONE = (primitive, operation, success) -> {
    };
    private static volatile Observer observer = NONE;

    private CriptaObservers() {
    }

    /** Replaces the observer; null removes it. */
    public static void register(Observer newObserver) {
        observer = newObserver == null ? NONE : newObserver;
    }

    static <T> T observe(String primitive, String operation, Supplier<T> body) {
        T result;
        try {
            result = body.get();
        } catch (RuntimeException e) {
            safeRecord(primitive, operation, false);
            throw e;
        }
        safeRecord(primitive, operation, true);
        return result;
    }

    static boolean check(String primitive, String operation, boolean success) {
        safeRecord(primitive, operation, success);
        return success;
    }

    private static void safeRecord(String primitive, String operation, boolean success) {
        try {
            observer.record(primitive, operation, success);
        } catch (RuntimeException ignored) {
            // Metrics must never break encryption.
        }
    }
}
