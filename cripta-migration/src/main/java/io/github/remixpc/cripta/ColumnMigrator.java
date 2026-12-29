package io.github.remixpc.cripta;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.regex.Pattern;

/**
 * Batch jobs over a table, in plain JDBC:
 * <ul>
 *   <li>{@link #reencrypt}: after a rotation, re-encrypts values still using an old key (idempotent: values on the
 *       primary key are skipped). With {@code fromPlaintext} it also encrypts existing plaintext, to adopt cripta on
 *       a column that already has data.</li>
 *   <li>{@link #reindex}: recomputes a blind index column from its encrypted source (after rotating the MAC keyset
 *       or adding an index to existing data).</li>
 *   <li>{@link #reindexSearch}: recomputes a search index column (for {@code @SearchIndex}), for the same reasons.</li>
 * </ul>
 * Rows are read in id order and committed per batch, so a job can be stopped and run again.
 */
public final class ColumnMigrator {
    /** Where connections come from; a {@code DataSource} fits: {@code new ColumnMigrator(ds::getConnection, ...)}. */
    @FunctionalInterface
    public interface ConnectionSource {
        Connection get() throws SQLException;
    }

    /** How the source column is encrypted: {@code @Encrypted} or {@code @Encrypted(mode = DETERMINISTIC)}. */
    public enum Mode { RANDOMIZED, DETERMINISTIC }

    /**
     * What a job did. {@code skipped} counts rows changed by the application while the job ran: they were left as
     * they are, because the application wrote a newer value.
     */
    public record Result(long scanned, long updated, long skipped) {
        public Result(long scanned, long updated) {
            this(scanned, updated, 0);
        }
    }

    /**
     * Where the values of a column stand. {@code ownKeys} counts values under a tenant or subject key: they follow
     * their own key and are never touched by {@link #reencrypt}.
     */
    public record KeyStatus(long values, long onPrimaryKey, long onOlderKeys, long plaintext, long ownKeys) {
        public KeyStatus(long values, long onPrimaryKey, long onOlderKeys, long plaintext) {
            this(values, onPrimaryKey, onOlderKeys, plaintext, 0);
        }

        public boolean upToDate() {
            return onOlderKeys == 0 && plaintext == 0;
        }
    }

    /** Called after each committed batch, e.g. to report progress or pause between batches. */
    @FunctionalInterface
    public interface BatchListener {
        BatchListener NONE = soFar -> {
        };

        void afterBatch(Result soFar) throws InterruptedException;
    }

    /**
     * @param table          table name
     * @param idColumn       primary key column (any orderable type)
     * @param column         encrypted column
     * @param context        context used by the application, e.g. {@code "Cliente.cpf"}
     * @param mode           how the column is encrypted
     * @param binary         true for {@code byte[]} columns (randomized only)
     * @param fromPlaintext  also encrypt values that are not encrypted yet; otherwise they stop the job
     */
    public record ReencryptSpec(String table, String idColumn, String column, String context, Mode mode,
                                boolean binary, boolean fromPlaintext) {
        public ReencryptSpec {
            identifiers(table, idColumn, column);
            Objects.requireNonNull(context, "context");
            Objects.requireNonNull(mode, "mode");
            if (binary && mode == Mode.DETERMINISTIC) {
                throw new CriptaException("Deterministic mode does not support binary columns");
            }
        }
    }

    /**
     * @param sourceColumn  encrypted column the index is computed from
     * @param sourceContext its context, e.g. {@code "Cliente.email"}
     * @param sourceMode    how the source column is encrypted
     * @param indexColumn   column that holds the blind index
     * @param indexName     index name, {@code "SimpleEntityName.field"} unless set on {@code @BlindIndex}
     */
    public record ReindexSpec(String table, String idColumn, String sourceColumn, String sourceContext,
                              Mode sourceMode, String indexColumn, String indexName, Normalize normalize, int bytes) {
        public ReindexSpec {
            identifiers(table, idColumn, sourceColumn, indexColumn);
            Objects.requireNonNull(sourceContext, "sourceContext");
            Objects.requireNonNull(indexName, "indexName");
            Objects.requireNonNull(normalize, "normalize");
        }
    }

    /**
     * What {@link #reindexSearch} recomputes. The settings must match the {@code @SearchIndex} annotation.
     *
     * @param indexName index name, {@code "SimpleEntityName.of"} unless set on {@code @SearchIndex}
     */
    @Experimental
    public record SearchReindexSpec(String table, String idColumn, String sourceColumn, String sourceContext,
                                    Mode sourceMode, String indexColumn, String indexName, SearchKind kind,
                                    Normalize normalize, int minLength, int maxLength, int bytes) {
        public SearchReindexSpec {
            identifiers(table, idColumn, sourceColumn, indexColumn);
            Objects.requireNonNull(sourceContext, "sourceContext");
            Objects.requireNonNull(indexName, "indexName");
            Objects.requireNonNull(kind, "kind");
            Objects.requireNonNull(normalize, "normalize");
        }

        /** With the {@code @SearchIndex} defaults: word prefixes, FOLD, 3 to 8 characters, 8-byte tokens. */
        public SearchReindexSpec(String table, String idColumn, String sourceColumn, String sourceContext,
                                 String indexColumn, String indexName) {
            this(table, idColumn, sourceColumn, sourceContext, Mode.RANDOMIZED, indexColumn, indexName,
                    SearchKind.WORD_PREFIXES, Normalize.FOLD, 3, 8, 8);
        }
    }

    private static final Pattern IDENTIFIER = Pattern.compile("[A-Za-z_][A-Za-z0-9_]{0,62}(\\.[A-Za-z_][A-Za-z0-9_]{0,62})?");

    private final ConnectionSource connections;
    private final FieldCipher fieldCipher;
    private final DeterministicCipher deterministicCipher;
    private final BlindIndexer blindIndexer;
    private final int batchSize;

    /** Ciphers may be null when a job does not need them. */
    public ColumnMigrator(ConnectionSource connections, FieldCipher fieldCipher,
                          DeterministicCipher deterministicCipher, BlindIndexer blindIndexer, int batchSize) {
        if (batchSize < 1) {
            throw new CriptaException("Batch size must be positive");
        }
        this.connections = connections;
        this.fieldCipher = fieldCipher;
        this.deterministicCipher = deterministicCipher;
        this.blindIndexer = blindIndexer;
        this.batchSize = batchSize;
    }

    public Result reencrypt(ReencryptSpec spec) throws SQLException {
        return reencrypt(spec, BatchListener.NONE);
    }

    /** Counts values on the primary key, on older keys and in plaintext, without changing anything. */
    public KeyStatus status(ReencryptSpec spec) throws SQLException {
        long[] counts = new long[4];
        Result scan = run(spec.table(), spec.idColumn(), spec.column(), spec.column(), spec.binary(), (id, value) -> {
            if (ownKeyed(value)) {
                counts[3]++;
                return null;
            }
            boolean encrypted = spec.binary() ? isBinaryEncrypted((byte[]) value)
                    : spec.mode() == Mode.DETERMINISTIC ? DeterministicCipher.isEncrypted((String) value)
                    : FieldCipher.isEncrypted((String) value);
            boolean primary = spec.binary() ? fieldCipher.usesPrimaryKey((byte[]) value)
                    : spec.mode() == Mode.DETERMINISTIC ? deterministicCipher.usesPrimaryKey((String) value)
                    : fieldCipher.usesPrimaryKey((String) value);
            counts[!encrypted ? 2 : primary ? 0 : 1]++;
            return null;
        }, BatchListener.NONE);
        return new KeyStatus(scan.scanned(), counts[0], counts[1], counts[2], counts[3]);
    }

    /** Like {@link #reencrypt(ReencryptSpec)}, reporting each batch to {@code listener}. */
    public Result reencrypt(ReencryptSpec spec, BatchListener listener) throws SQLException {
        if (spec.mode() == Mode.DETERMINISTIC) {
            require(deterministicCipher, "DAEAD");
        } else {
            require(fieldCipher, "AEAD");
        }
        return run(spec.table(), spec.idColumn(), spec.column(), spec.column(), spec.binary(), (id, value) -> {
            if (ownKeyed(value)) {
                return null; // tenant or subject key: never re-encrypt, and never treat as plaintext
            }
            if (spec.binary()) {
                byte[] stored = (byte[]) value;
                if (fieldCipher.usesPrimaryKey(stored)) {
                    return null;
                }
                byte[] plain = isBinaryEncrypted(stored)
                        ? readable(spec, () -> fieldCipher.decryptBytes(stored, spec.context()))
                        : plaintextAllowed(spec, stored);
                return fieldCipher.encryptBytes(plain, spec.context());
            }
            String stored = (String) value;
            if (spec.mode() == Mode.DETERMINISTIC) {
                if (deterministicCipher.usesPrimaryKey(stored)) {
                    return null;
                }
                String plain = DeterministicCipher.isEncrypted(stored)
                        ? readable(spec, () -> deterministicCipher.decrypt(stored, spec.context()))
                        : plaintextAllowed(spec, stored);
                return deterministicCipher.encrypt(plain, spec.context());
            }
            if (fieldCipher.usesPrimaryKey(stored)) {
                return null;
            }
            String plain = FieldCipher.isEncrypted(stored)
                    ? readable(spec, () -> fieldCipher.decrypt(stored, spec.context()))
                    : plaintextAllowed(spec, stored);
            return fieldCipher.encrypt(plain, spec.context());
        }, listener);
    }

    /**
     * Re-encrypts tenant values that are not on their tenant's primary key (after {@link TenantCipher#rotate}),
     * reading the tenant of each row from {@code tenantColumn}. With {@code onlyTenant}, only that tenant's rows.
     * Values under the application key or in plaintext are left alone.
     */
    public Result reencryptTenantValues(ReencryptSpec spec, String tenantColumn, String onlyTenant,
                                        TenantCipher tenants, BatchListener listener) throws SQLException {
        identifiers(tenantColumn);
        if (spec.mode() == Mode.DETERMINISTIC) {
            throw new CriptaException("Deterministic columns use the application key, not tenant keys");
        }
        return run(spec.table(), spec.idColumn(), spec.column(), spec.column(), spec.binary(), tenantColumn,
                onlyTenant, (id, value, tenant) -> {
                    if (tenant == null || !(spec.binary() ? TenantCipher.isTenantValue((byte[]) value)
                            : TenantCipher.isTenantValue((String) value))) {
                        return null;
                    }
                    if (spec.binary()) {
                        byte[] stored = (byte[]) value;
                        return tenants.usesPrimaryKey(tenant, stored) ? null
                                : tenants.encryptBytes(tenant, tenants.decryptBytes(tenant, stored, spec.context()),
                                spec.context());
                    }
                    String stored = (String) value;
                    return tenants.usesPrimaryKey(tenant, stored) ? null
                            : tenants.encrypt(tenant, tenants.decrypt(tenant, stored, spec.context()), spec.context());
                }, listener);
    }

    public Result reindex(ReindexSpec spec) throws SQLException {
        return reindex(spec, null, null);
    }

    /**
     * Like {@link #reindex(ReindexSpec)}, for tables where some source values are under tenant keys: the tenant of
     * each row is read from {@code tenantColumn}.
     */
    public Result reindex(ReindexSpec spec, String tenantColumn, TenantCipher tenants) throws SQLException {
        return reindex(spec, tenantColumn, tenants, BatchListener.NONE);
    }

    /** Like {@link #reindex(ReindexSpec, String, TenantCipher)}, reporting progress after each batch. */
    public Result reindex(ReindexSpec spec, String tenantColumn, TenantCipher tenants, BatchListener listener)
            throws SQLException {
        require(blindIndexer, "MAC");
        return reindexRows(spec.table(), spec.idColumn(), spec.sourceColumn(), spec.sourceContext(),
                spec.sourceMode(), spec.indexColumn(), tenantColumn, tenants,
                plain -> blindIndexer.index(spec.indexName(), plain, spec.normalize(), spec.bytes()), listener);
    }

    /** Recomputes the tokens of a {@code @SearchIndex} column from its encrypted source. Null sources are skipped. */
    @Experimental
    public Result reindexSearch(SearchReindexSpec spec) throws SQLException {
        return reindexSearch(spec, null, null);
    }

    /** Like {@link #reindexSearch(SearchReindexSpec)}, reading each row's tenant from {@code tenantColumn}. */
    @Experimental
    public Result reindexSearch(SearchReindexSpec spec, String tenantColumn, TenantCipher tenants) throws SQLException {
        return reindexSearch(spec, tenantColumn, tenants, BatchListener.NONE);
    }

    /** Like {@link #reindexSearch(SearchReindexSpec, String, TenantCipher)}, reporting progress after each batch. */
    @Experimental
    public Result reindexSearch(SearchReindexSpec spec, String tenantColumn, TenantCipher tenants,
                                BatchListener listener) throws SQLException {
        require(blindIndexer, "MAC");
        return reindexRows(spec.table(), spec.idColumn(), spec.sourceColumn(), spec.sourceContext(),
                spec.sourceMode(), spec.indexColumn(), tenantColumn, tenants,
                plain -> blindIndexer.searchTokens(spec.indexName(), plain, spec.kind(), spec.normalize(),
                        spec.minLength(), spec.maxLength(), spec.bytes()), listener);
    }

    private Result reindexRows(String table, String idColumn, String sourceColumn, String sourceContext,
                               Mode sourceMode, String indexColumn, String tenantColumn, TenantCipher tenants,
                               java.util.function.Function<String, String> index,
                               BatchListener listener) throws SQLException {
        require(sourceMode == Mode.DETERMINISTIC ? deterministicCipher : fieldCipher,
                sourceMode == Mode.DETERMINISTIC ? "DAEAD" : "AEAD");
        if (tenantColumn != null) {
            identifiers(tenantColumn);
            Objects.requireNonNull(tenants, "tenants");
        }
        return run(table, idColumn, sourceColumn, indexColumn, false, tenantColumn, null, (id, value, tenant) -> {
            String stored = (String) value;
            String plain;
            if (TenantCipher.isTenantValue(stored)) {
                if (tenants == null || tenant == null) {
                    throw new CriptaException("Row in " + table + "." + sourceColumn
                            + " is under a tenant key: pass the tenant column");
                }
                plain = tenants.decrypt(tenant, stored, sourceContext);
            } else if (sourceMode == Mode.DETERMINISTIC) {
                plain = deterministicCipher.decrypt(stored, sourceContext);
            } else {
                plain = fieldCipher.decrypt(stored, sourceContext);
            }
            return index.apply(plain);
        }, listener);
    }

    @FunctionalInterface
    private interface RowTransform {
        /** New value for the target column, or null to leave the row unchanged. */
        Object apply(Object id, Object sourceValue);
    }

    @FunctionalInterface
    private interface OwnerTransform {
        Object apply(Object id, Object sourceValue, String owner);
    }

    private Result run(String table, String idColumn, String sourceColumn, String targetColumn, boolean binary,
                       RowTransform transform, BatchListener listener) throws SQLException {
        return run(table, idColumn, sourceColumn, targetColumn, binary, null, null,
                (id, value, owner) -> transform.apply(id, value), listener);
    }

    /** {@code ownerColumn}, if set, is read with each row; {@code onlyOwner}, if set, limits the rows to one owner. */
    private Result run(String table, String idColumn, String sourceColumn, String targetColumn, boolean binary,
                       String ownerColumn, String onlyOwner, OwnerTransform transform, BatchListener listener)
            throws SQLException {
        String columns = idColumn + ", " + sourceColumn + (ownerColumn == null ? "" : ", " + ownerColumn);
        String filter = sourceColumn + " is not null" + (onlyOwner == null ? "" : " and " + ownerColumn + " = ?");
        String selectFirst = "select " + columns + " from " + table + " where " + filter + " order by " + idColumn;
        String selectNext = "select " + columns + " from " + table + " where " + filter + " and " + idColumn
                + " > ? order by " + idColumn;
        // Compare-and-set: a row the application changed since it was read is skipped, never overwritten.
        String update = "update " + table + " set " + targetColumn + " = ? where " + idColumn + " = ? and "
                + sourceColumn + " = ?";
        long scanned = 0;
        long updated = 0;
        long skipped = 0;
        Object lastId = null;
        try (Connection connection = connections.get()) {
            boolean autoCommit = connection.getAutoCommit();
            connection.setAutoCommit(false);
            try {
                while (true) {
                    List<Object[]> changes = new ArrayList<>();
                    int rows = 0;
                    try (PreparedStatement select = connection.prepareStatement(lastId == null ? selectFirst : selectNext)) {
                        select.setMaxRows(batchSize);
                        int p = 1;
                        if (onlyOwner != null) {
                            select.setString(p++, onlyOwner);
                        }
                        if (lastId != null) {
                            select.setObject(p, lastId);
                        }
                        try (ResultSet rs = select.executeQuery()) {
                            while (rs.next()) {
                                rows++;
                                lastId = rs.getObject(1);
                                Object value = binary ? rs.getBytes(2) : rs.getString(2);
                                Object replacement = transform.apply(lastId, value,
                                        ownerColumn == null ? null : rs.getString(3));
                                if (replacement != null) {
                                    changes.add(new Object[]{replacement, lastId, value});
                                }
                            }
                        }
                    }
                    if (!changes.isEmpty()) {
                        try (PreparedStatement stmt = connection.prepareStatement(update)) {
                            for (Object[] change : changes) {
                                stmt.setObject(1, change[0]);
                                stmt.setObject(2, change[1]);
                                stmt.setObject(3, change[2]);
                                stmt.addBatch();
                            }
                            for (int count : stmt.executeBatch()) {
                                if (count == 0) {
                                    skipped++;
                                }
                            }
                        }
                    }
                    connection.commit();
                    scanned += rows;
                    updated += changes.size();
                    Result soFar = new Result(scanned, updated - skipped, skipped);
                    if (rows < batchSize) {
                        return soFar;
                    }
                    try {
                        listener.afterBatch(soFar);
                    } catch (InterruptedException e) {
                        Thread.currentThread().interrupt();
                        return soFar;
                    }
                }
            } catch (SQLException | RuntimeException e) {
                connection.rollback();
                throw e;
            } finally {
                connection.setAutoCommit(autoCommit);
            }
        } catch (SQLException ignored) {
            // BatchUpdateException can include SQL parameter values and nested driver exceptions.
            throw new SQLException("Migration database operation failed");
        } catch (RuntimeException failure) {
            if (failure instanceof CriptaException && failure.getSuppressed().length == 0) throw failure;
            throw new CriptaException("Migration operation failed");
        }
    }

    private static <T> T plaintextAllowed(ReencryptSpec spec, T value) {
        if (!spec.fromPlaintext()) {
            throw new CriptaException("Row in " + spec.table() + "." + spec.column()
                    + " is not encrypted. Run with fromPlaintext to encrypt existing plaintext.");
        }
        return value;
    }

    /** Report only schema metadata because row identifiers can contain personal data. */
    private static <T> T readable(ReencryptSpec spec, java.util.function.Supplier<T> decrypt) {
        try {
            return decrypt.get();
        } catch (CriptaException e) {
            throw new CriptaException("Row in " + spec.table() + "." + spec.column()
                    + " cannot be decrypted. Check the source data and keys before retrying.");
        }
    }

    private static boolean ownKeyed(Object value) {
        return value instanceof String s
                ? TenantCipher.isTenantValue(s) || s.startsWith(SubjectCipher.TEXT_PREFIX)
                : TenantCipher.isTenantValue((byte[]) value);
    }

    private static boolean isBinaryEncrypted(byte[] stored) {
        return stored.length > 1 && stored[0] == FieldCipher.BINARY_VERSION;
    }

    private static void require(Object cipher, String keyset) {
        if (cipher == null) {
            throw new CriptaException("This job needs the " + keyset + " keyset");
        }
    }

    private static void identifiers(String... names) {
        for (String name : names) {
            if (name == null || !IDENTIFIER.matcher(name).matches()) {
                throw new CriptaException("Invalid SQL identifier");
            }
        }
    }
}
