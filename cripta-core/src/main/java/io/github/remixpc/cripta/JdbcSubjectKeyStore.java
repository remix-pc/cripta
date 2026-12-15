package io.github.remixpc.cripta;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.time.Instant;
import java.util.Optional;
import java.util.regex.Pattern;

/**
 * {@link SubjectKeyStore} in a SQL table:
 * <pre>
 * create table cripta_subject_key (
 *   subject_id varchar(128) primary key,
 *   keyset     varchar(4000) not null,   -- encrypted with the application AEAD keyset
 *   created_at timestamp not null
 * );
 * </pre>
 * Back the table up like the data it protects, and make deletes final: a deleted key must not come back
 * from a backup restore, or the "forgotten" data becomes readable again.
 */
public final class JdbcSubjectKeyStore implements SubjectKeyStore {
    private static final Pattern IDENTIFIER = Pattern.compile("[A-Za-z_][A-Za-z0-9_.]{0,127}");

    private final ColumnMigrator.ConnectionSource connections;
    private final String table;

    public JdbcSubjectKeyStore(ColumnMigrator.ConnectionSource connections) {
        this(connections, "cripta_subject_key");
    }

    public JdbcSubjectKeyStore(ColumnMigrator.ConnectionSource connections, String table) {
        if (!IDENTIFIER.matcher(table).matches()) {
            throw new CriptaException("Invalid table name: " + table);
        }
        this.connections = connections;
        this.table = table;
    }

    /** Creates the table if it does not exist (portable DDL). */
    public void createTableIfMissing() {
        try (Connection c = connections.get(); Statement s = c.createStatement()) {
            s.execute("create table if not exists " + table + " (subject_id varchar(128) primary key, "
                    + "keyset varchar(4000) not null, created_at timestamp not null)");
        } catch (SQLException e) {
            throw new CriptaException("Could not create " + table, e);
        }
    }

    @Override
    public Optional<String> load(String subjectId) {
        try (Connection c = connections.get();
             PreparedStatement ps = c.prepareStatement("select keyset from " + table + " where subject_id = ?")) {
            ps.setString(1, subjectId);
            try (ResultSet rs = ps.executeQuery()) {
                return rs.next() ? Optional.of(rs.getString(1)) : Optional.empty();
            }
        } catch (SQLException e) {
            throw new CriptaException("Could not load subject key", e);
        }
    }

    @Override
    public boolean saveIfAbsent(String subjectId, String encryptedKeyset) {
        try (Connection c = connections.get();
             PreparedStatement ps = c.prepareStatement(
                     "insert into " + table + " (subject_id, keyset, created_at) values (?, ?, ?)")) {
            ps.setString(1, subjectId);
            ps.setString(2, encryptedKeyset);
            ps.setObject(3, java.sql.Timestamp.from(Instant.now()));
            ps.executeUpdate();
            return true;
        } catch (SQLException e) {
            // Unique violation (SQLState class 23): another thread or node created it first.
            if (e.getSQLState() != null && e.getSQLState().startsWith("23")) {
                return false;
            }
            throw failure("Could not save subject key", e);
        }
    }

    @Override
    public boolean replace(String subjectId, String expected, String replacement) {
        try (Connection c = connections.get();
             PreparedStatement ps = c.prepareStatement(
                     "update " + table + " set keyset = ? where subject_id = ? and keyset = ?")) {
            ps.setString(1, replacement);
            ps.setString(2, subjectId);
            ps.setString(3, expected);
            return ps.executeUpdate() > 0;
        } catch (SQLException e) {
            throw failure("Could not replace key", e);
        }
    }

    /**
     * SQLState 22001 (string data right truncation): the keyset no longer fits the column, usually after many
     * rotations.
     */
    private CriptaException failure(String message, SQLException e) {
        if ("22001".equals(e.getSQLState())) {
            return new CriptaException("The keyset is too large for " + table + ".keyset (each rotation adds a key)."
                    + " Re-encrypt the owner's values and call TenantCipher.removeOlderKeys, or widen the column.", e);
        }
        return new CriptaException(message, e);
    }

    @Override
    public java.util.List<String> ids(String after, int limit) {
        String sql = "select subject_id from " + table + (after == null ? "" : " where subject_id > ?")
                + " order by subject_id";
        try (Connection c = connections.get(); PreparedStatement ps = c.prepareStatement(sql)) {
            ps.setMaxRows(limit);
            if (after != null) {
                ps.setString(1, after);
            }
            java.util.List<String> ids = new java.util.ArrayList<>();
            try (ResultSet rs = ps.executeQuery()) {
                while (rs.next()) {
                    ids.add(rs.getString(1));
                }
            }
            return ids;
        } catch (SQLException e) {
            throw new CriptaException("Could not list keys", e);
        }
    }

    @Override
    public boolean delete(String subjectId) {
        try (Connection c = connections.get();
             PreparedStatement ps = c.prepareStatement("delete from " + table + " where subject_id = ?")) {
            ps.setString(1, subjectId);
            return ps.executeUpdate() > 0;
        } catch (SQLException e) {
            throw new CriptaException("Could not delete subject key", e);
        }
    }
}
