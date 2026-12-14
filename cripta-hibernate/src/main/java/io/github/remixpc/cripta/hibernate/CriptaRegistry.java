package io.github.remixpc.cripta.hibernate;

import io.github.remixpc.cripta.BlindIndexer;
import io.github.remixpc.cripta.CriptaException;
import io.github.remixpc.cripta.DeterministicCipher;
import io.github.remixpc.cripta.FieldCipher;
import io.github.remixpc.cripta.RowTagger;

/**
 * Hands the ciphers to the Hibernate types and listeners, which Hibernate instantiates itself.
 * The Spring Boot starter registers them automatically; without Spring call the {@code register} methods at startup,
 * before the first entity is read or written.
 */
public final class CriptaRegistry {
    private static volatile FieldCipher fieldCipher;
    private static volatile DeterministicCipher deterministicCipher;
    private static volatile BlindIndexer blindIndexer;
    private static volatile RowTagger rowTagger;
    private static final java.util.Set<EncryptedColumn> COLUMNS = new java.util.concurrent.CopyOnWriteArraySet<>();

    private CriptaRegistry() {
    }

    public static void register(FieldCipher cipher) {
        fieldCipher = cipher;
    }

    public static void register(DeterministicCipher cipher) {
        deterministicCipher = cipher;
    }

    public static void register(BlindIndexer indexer) {
        blindIndexer = indexer;
    }

    public static void register(RowTagger tagger) {
        rowTagger = tagger;
    }

    static FieldCipher fieldCipher() {
        return require(fieldCipher, "FieldCipher", "AEAD");
    }

    static DeterministicCipher deterministicCipher() {
        return require(deterministicCipher, "DeterministicCipher", "DAEAD");
    }

    static BlindIndexer blindIndexer() {
        return require(blindIndexer, "BlindIndexer", "MAC");
    }

    static RowTagger rowTagger() {
        return require(rowTagger, "RowTagger", "MAC");
    }

    /** Every {@link Encrypted} column of the entities mapped so far (filled when a SessionFactory starts). */
    public static java.util.List<EncryptedColumn> encryptedColumns() {
        return java.util.List.copyOf(COLUMNS);
    }

    static void addColumn(EncryptedColumn column) {
        COLUMNS.add(column);
    }

    private static <T> T require(T value, String what, String keyset) {
        if (value == null) {
            throw new CriptaException("No " + what + " registered. Configure the " + keyset + " keyset "
                    + "(cripta-spring-boot-starter), or call CriptaRegistry.register(...) at startup.");
        }
        return value;
    }
}
