package io.github.remixpc.cripta;

/** Fresh keys for every purpose. */
final class TestKeys {
    private TestKeys() {
    }

    static StaticKeyProvider all() {
        StaticKeyProvider.Builder b = StaticKeyProvider.builder();
        for (Purpose p : Purpose.values()) {
            b.keyset(p, Keysets.generate(p));
        }
        return b.build();
    }
}
