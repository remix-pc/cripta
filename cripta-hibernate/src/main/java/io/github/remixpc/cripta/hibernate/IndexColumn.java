package io.github.remixpc.cripta.hibernate;

import io.github.remixpc.cripta.ColumnMigrator;
import io.github.remixpc.cripta.Normalize;
import io.github.remixpc.cripta.SearchKind;
import io.github.remixpc.cripta.TenantCipher;

import java.sql.SQLException;

/**
 * A {@link BlindIndex} or {@link SearchIndex} column found in the Hibernate mapping at startup, computed from an
 * {@link Encrypted} source column, with what a reindex job needs.
 *
 * @param search       true for {@code @SearchIndex}, false for {@code @BlindIndex}
 * @param tenantColumn physical column holding the tenant, or null
 */
@io.github.remixpc.cripta.Internal
public record IndexColumn(String entity, String table, String idColumn, String sourceColumn, String sourceContext,
                          Encrypted.Mode sourceMode, String indexColumn, String indexName, boolean search,
                          Normalize normalize, int bytes, SearchKind kind, int minLength, int maxLength,
                          String tenantColumn) {

    /** Recomputes this index from its source with the current MAC primary key. */
    public ColumnMigrator.Result reindex(ColumnMigrator migrator, TenantCipher tenants,
                                        ColumnMigrator.BatchListener listener) throws SQLException {
        ColumnMigrator.Mode mode = sourceMode == Encrypted.Mode.DETERMINISTIC
                ? ColumnMigrator.Mode.DETERMINISTIC : ColumnMigrator.Mode.RANDOMIZED;
        String tenant = tenants == null ? null : tenantColumn;
        if (search) {
            return migrator.reindexSearch(new ColumnMigrator.SearchReindexSpec(table, idColumn, sourceColumn,
                    sourceContext, mode, indexColumn, indexName, kind, normalize, minLength, maxLength, bytes),
                    tenant, tenant == null ? null : tenants, listener);
        }
        return migrator.reindex(new ColumnMigrator.ReindexSpec(table, idColumn, sourceColumn, sourceContext, mode,
                indexColumn, indexName, normalize, bytes), tenant, tenant == null ? null : tenants, listener);
    }
}
