package io.github.remixpc.cripta.e2ee;

import java.util.Objects;
import java.util.function.Consumer;

/** Not a bean or record. Explicit access only. Use a disposal action for mutable secrets. */
public final class Sensitive<T> implements AutoCloseable {
    private transient T value;
    private final transient Consumer<T> dispose;

    public Sensitive(T value, Consumer<T> dispose) {
        this.value = Objects.requireNonNull(value);
        this.dispose = Objects.requireNonNull(dispose);
    }

    public synchronized T reveal() {
        if (value == null) throw new IllegalStateException("Closed");
        return value;
    }

    @Override
    public synchronized void close() {
        T previous = value;
        value = null;
        if (previous != null) dispose.accept(previous);
    }

    @Override
    public String toString() { return "[REDACTED]"; }
}
