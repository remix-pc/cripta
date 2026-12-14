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
    private static volatile io.github.remixpc.cripta.TenantCipher tenantCipher;
    private static volatile JsonSupport json;
    private static volatile boolean tenantStrict;
    private static final java.util.Set<EncryptedColumn> COLUMNS = new java.util.concurrent.CopyOnWriteArraySet<>();
    private static final java.util.Set<IndexColumn> INDEXES = new java.util.concurrent.CopyOnWriteArraySet<>();

    private CriptaRegistry() {
    }

    /** Sets the cipher used by {@code @Encrypted}. The Spring Boot starter calls this. */
    public static void register(FieldCipher cipher) {
        fieldCipher = cipher;
    }

    /** Sets the cipher used by {@code @Encrypted(mode = DETERMINISTIC)}. */
    public static void register(DeterministicCipher cipher) {
        deterministicCipher = cipher;
    }

    /** Sets the indexer used by {@code @BlindIndex} and {@code @SearchIndex}. */
    public static void register(BlindIndexer indexer) {
        blindIndexer = indexer;
    }

    /** Sets the tagger used by {@code @RowTag}. */
    public static void register(RowTagger tagger) {
        rowTagger = tagger;
    }

    /** With a TenantCipher, randomized {@code @Encrypted} values use the current tenant's key. */
    public static void register(io.github.remixpc.cripta.TenantCipher cipher) {
        tenantCipher = cipher;
    }

    /** JSON mapper for complex {@code @Encrypted} types: a Jackson 3 JsonMapper or a Jackson 2 ObjectMapper. */
    public static void registerJsonMapper(Object mapper) {
        json = JsonSupport.of(mapper);
    }

    /** With tenant keys on, refuse randomized values that are not under a tenant key (no app-key fallback). */
    public static void setTenantStrict(boolean strict) {
        tenantStrict = strict;
    }

    static boolean tenantStrict() {
        return tenantStrict;
    }

    /** Null unless tenant keys are on. */
    static io.github.remixpc.cripta.TenantCipher tenantCipher() {
        return tenantCipher;
    }

    static JsonSupport json() {
        JsonSupport current = json;
        if (current == null) {
            current = JsonSupport.detect();
            json = current;
        }
        return current;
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
    /** {@code @BlindIndex} and {@code @SearchIndex} columns computed from {@code @Encrypted} sources. */
    @io.github.remixpc.cripta.Internal
    public static java.util.List<IndexColumn> indexColumns() {
        return java.util.List.copyOf(INDEXES);
    }

    static void addIndex(IndexColumn index) {
        INDEXES.add(index);
    }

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
