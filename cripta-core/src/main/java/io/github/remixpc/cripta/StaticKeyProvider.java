package io.github.remixpc.cripta;

import com.google.crypto.tink.KeysetHandle;

import java.util.EnumMap;
import java.util.Map;
import java.util.Objects;

/** A {@link KeyProvider} backed by keysets loaded once at startup. */
public final class StaticKeyProvider implements KeyProvider {
    private final Map<Purpose, KeysetHandle> keysets;

    private StaticKeyProvider(Map<Purpose, KeysetHandle> keysets) {
        this.keysets = new EnumMap<>(keysets);
    }

    public static Builder builder() {
        return new Builder();
    }

    @Override
    public KeysetHandle keyset(Purpose purpose) {
        KeysetHandle handle = keysets.get(purpose);
        if (handle == null) {
            throw new CriptaException("No keyset configured for purpose " + purpose
                    + " (set " + purpose.envName() + " or cripta.keysets." + purpose.name().toLowerCase() + ")");
        }
        return handle;
    }

    public static final class Builder {
        private final Map<Purpose, KeysetHandle> keysets = new EnumMap<>(Purpose.class);

        public Builder keyset(Purpose purpose, KeysetHandle handle) {
            keysets.put(Objects.requireNonNull(purpose), Objects.requireNonNull(handle));
            return this;
        }

        public StaticKeyProvider build() {
            return new StaticKeyProvider(keysets);
        }
    }

    @Override
    public String toString() {
        return "StaticKeyProvider" + keysets.keySet();
    }
}
