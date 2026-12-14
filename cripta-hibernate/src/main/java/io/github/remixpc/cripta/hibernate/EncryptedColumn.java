package io.github.remixpc.cripta.hibernate;

import io.github.remixpc.cripta.ColumnMigrator;

/**
 * An {@link Encrypted} column found in the Hibernate mapping at startup, with what a re-encryption job needs.
 *
 * @param entity   simple entity name, e.g. {@code Cliente}
 * @param property field name
 * @param table    physical table name
 * @param idColumn physical id column
 * @param column   physical column name
 * @param context  context the values are bound to
 * @param tenantColumn physical column holding the tenant ({@code @TenantId} or {@link TenantColumn}), or null
 */
@io.github.remixpc.cripta.Internal
public record EncryptedColumn(String entity, String property, String table, String idColumn, String column,
                              String context, Encrypted.Mode mode, boolean binary, String tenantColumn) {
    public EncryptedColumn(String entity, String property, String table, String idColumn, String column,
                           String context, Encrypted.Mode mode, boolean binary) {
        this(entity, property, table, idColumn, column, context, mode, binary, null);
    }

    /** The migrator spec for this column. */
    public ColumnMigrator.ReencryptSpec reencryptSpec(boolean fromPlaintext) {
        return new ColumnMigrator.ReencryptSpec(table, idColumn, column, context,
                mode == Encrypted.Mode.DETERMINISTIC ? ColumnMigrator.Mode.DETERMINISTIC : ColumnMigrator.Mode.RANDOMIZED,
                binary, fromPlaintext);
    }
}
