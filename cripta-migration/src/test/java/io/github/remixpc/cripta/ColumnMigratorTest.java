package io.github.remixpc.cripta;

import com.google.crypto.tink.KeysetHandle;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.Statement;
import java.util.concurrent.atomic.AtomicInteger;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class ColumnMigratorTest {
    static final AtomicInteger DB = new AtomicInteger();
    String url;
    StaticKeyProvider v1;

    ColumnMigrator.ConnectionSource connections() {
        return () -> DriverManager.getConnection(url);
    }

    @Test
    void jdbcFailuresDoNotPropagateDriverPayloads() {
        var migration = new ColumnMigrator(() -> {
            throw new java.sql.SQLException("BOUNDARY_PRIVATE_947");
        }, new FieldCipher(v1), null, null, 5);
        var spec = new ColumnMigrator.ReencryptSpec("cliente", "id", "cpf", "Cliente.cpf",
                ColumnMigrator.Mode.RANDOMIZED, false, false);
        assertThatThrownBy(() -> migration.status(spec)).isInstanceOf(java.sql.SQLException.class)
                .hasMessageNotContaining("BOUNDARY_PRIVATE_947").hasNoCause();
    }

    @BeforeEach
    void setUp() throws Exception {
        url = "jdbc:h2:mem:migr" + DB.incrementAndGet() + ";DB_CLOSE_DELAY=-1";
        v1 = TestKeys.all();
        try (Connection c = DriverManager.getConnection(url); Statement s = c.createStatement()) {
            s.execute("create table cliente (id bigint primary key, cpf varchar(1024), doc varbinary(1024), "
                    + "sus varchar(1024), email varchar(1024), email_bidx varchar(64))");
        }
    }

    private void insert(long id, String cpf, byte[] doc, String sus, String email) throws Exception {
        try (Connection c = DriverManager.getConnection(url);
             PreparedStatement ps = c.prepareStatement("insert into cliente (id, cpf, doc, sus, email) values (?, ?, ?, ?, ?)")) {
            ps.setLong(1, id);
            ps.setString(2, cpf);
            ps.setBytes(3, doc);
            ps.setString(4, sus);
            ps.setString(5, email);
            ps.executeUpdate();
        }
    }

    private Object column(String col, long id) throws Exception {
        try (Connection c = DriverManager.getConnection(url);
             PreparedStatement ps = c.prepareStatement("select " + col + " from cliente where id = ?")) {
            ps.setLong(1, id);
            try (ResultSet rs = ps.executeQuery()) {
                rs.next();
                return rs.getObject(1);
            }
        }
    }

    private static StaticKeyProvider rotated(StaticKeyProvider keys) {
        StaticKeyProvider.Builder b = StaticKeyProvider.builder();
        for (Purpose p : Purpose.values()) {
            KeysetHandle h = keys.keyset(p);
            b.keyset(p, Keysets.rotate(h, p));
        }
        return b.build();
    }

    private ColumnMigrator migrator(StaticKeyProvider keys, int batch) {
        return new ColumnMigrator(connections(), new FieldCipher(keys), new DeterministicCipher(keys),
                new BlindIndexer(keys), batch);
    }

    @Test
    void reencryptsOldValuesInBatchesAndIsIdempotent() throws Exception {
        FieldCipher old = new FieldCipher(v1);
        DeterministicCipher oldDet = new DeterministicCipher(v1);
        for (long id = 1; id <= 25; id++) {
            insert(id, old.encrypt("cpf-" + id, "Cliente.cpf"), old.encryptBytes(new byte[]{(byte) id}, "Cliente.doc"),
                    oldDet.encrypt("sus-" + id, "Cliente.sus"), null);
        }
        insert(26, null, null, null, null);
        StaticKeyProvider v2 = rotated(v1);
        ColumnMigrator migrator = migrator(v2, 7);
        FieldCipher current = new FieldCipher(v2);

        var cpf = migrator.reencrypt(new ColumnMigrator.ReencryptSpec("cliente", "id", "cpf", "Cliente.cpf",
                ColumnMigrator.Mode.RANDOMIZED, false, false));
        var doc = migrator.reencrypt(new ColumnMigrator.ReencryptSpec("cliente", "id", "doc", "Cliente.doc",
                ColumnMigrator.Mode.RANDOMIZED, true, false));
        var sus = migrator.reencrypt(new ColumnMigrator.ReencryptSpec("cliente", "id", "sus", "Cliente.sus",
                ColumnMigrator.Mode.DETERMINISTIC, false, false));

        assertThat(cpf).isEqualTo(new ColumnMigrator.Result(25, 25));
        assertThat(doc.updated()).isEqualTo(25);
        assertThat(sus.updated()).isEqualTo(25);
        String cpf7 = (String) column("cpf", 7);
        assertThat(current.usesPrimaryKey(cpf7)).isTrue();
        assertThat(current.decrypt(cpf7, "Cliente.cpf")).isEqualTo("cpf-7");
        assertThat(column("sus", 7)).isEqualTo(new DeterministicCipher(v2).encrypt("sus-7", "Cliente.sus"));

        var again = migrator.reencrypt(new ColumnMigrator.ReencryptSpec("cliente", "id", "cpf", "Cliente.cpf",
                ColumnMigrator.Mode.RANDOMIZED, false, false));
        assertThat(again).isEqualTo(new ColumnMigrator.Result(25, 0));
    }

    @Test
    void plaintextStopsTheJobUnlessAllowed() throws Exception {
        insert(1, "123.456.789-09", null, null, null);
        ColumnMigrator migrator = migrator(v1, 100);
        var strict = new ColumnMigrator.ReencryptSpec("cliente", "id", "cpf", "Cliente.cpf",
                ColumnMigrator.Mode.RANDOMIZED, false, false);

        assertThatThrownBy(() -> migrator.reencrypt(strict)).hasMessageContaining("not encrypted")
                .hasMessageNotContaining("123.456");
        assertThat(column("cpf", 1)).isEqualTo("123.456.789-09");

        migrator.reencrypt(new ColumnMigrator.ReencryptSpec("cliente", "id", "cpf", "Cliente.cpf",
                ColumnMigrator.Mode.RANDOMIZED, false, true));
        assertThat(new FieldCipher(v1).decrypt((String) column("cpf", 1), "Cliente.cpf")).isEqualTo("123.456.789-09");
    }

    @Test
    void tenantValuesAreCountedApartAndNeverReencrypted() throws Exception {
        var store = new JdbcSubjectKeyStore(connections(), "cripta_tenant_key");
        store.createTableIfMissing();
        String tenantValue = new TenantCipher(v1, store).encrypt("acme", "x", "Cliente.cpf");
        insert(1, tenantValue, null, null, null);
        insert(2, new FieldCipher(v1).encrypt("y", "Cliente.cpf"), null, null, null);
        ColumnMigrator migrator = migrator(rotated(v1), 100);
        var spec = new ColumnMigrator.ReencryptSpec("cliente", "id", "cpf", "Cliente.cpf",
                ColumnMigrator.Mode.RANDOMIZED, false, true);

        assertThat(migrator.status(spec)).isEqualTo(new ColumnMigrator.KeyStatus(2, 0, 1, 0, 1));
        migrator.reencrypt(spec);

        assertThat(column("cpf", 1)).isEqualTo(tenantValue);
        assertThat(migrator.status(spec)).isEqualTo(new ColumnMigrator.KeyStatus(2, 1, 0, 0, 1));
    }

    @Test
    void reindexRecomputesBlindIndexes() throws Exception {
        FieldCipher cipher = new FieldCipher(v1);
        insert(1, null, null, null, cipher.encrypt("Maria@X.com", "Cliente.email"));
        insert(2, null, null, null, cipher.encrypt("joao@x.com", "Cliente.email"));
        StaticKeyProvider v2 = rotated(v1);

        var result = migrator(v2, 1).reindex(new ColumnMigrator.ReindexSpec("cliente", "id", "email", "Cliente.email",
                ColumnMigrator.Mode.RANDOMIZED, "email_bidx", "Cliente.email", Normalize.LOWER_TRIM, 16));

        assertThat(result.updated()).isEqualTo(2);
        assertThat(column("email_bidx", 1))
                .isEqualTo(new BlindIndexer(v2).index("Cliente.email", "maria@x.com", Normalize.LOWER_TRIM));
    }

    @Test
    void reindexSearchRecomputesTokensIncludingTenantRows() throws Exception {
        try (Connection c = DriverManager.getConnection(url); Statement s = c.createStatement()) {
            s.execute("alter table cliente add column tenant varchar(64)");
            s.execute("alter table cliente add column email_search varchar(2048)");
        }
        var store = new JdbcSubjectKeyStore(connections(), "cripta_tenant_key");
        store.createTableIfMissing();
        TenantCipher tenants = new TenantCipher(v1, store);
        insert(1, null, null, null, new FieldCipher(v1).encrypt("Maria da Silva", "Cliente.email"));
        insert(2, null, null, null, tenants.encrypt("acme", "João Souza", "Cliente.email"));
        insert(3, null, null, null, null);
        try (Connection c = DriverManager.getConnection(url); Statement s = c.createStatement()) {
            s.execute("update cliente set tenant = 'acme' where id = 2");
        }
        StaticKeyProvider v2 = rotated(v1);
        var spec = new ColumnMigrator.SearchReindexSpec("cliente", "id", "email", "Cliente.email", "email_search",
                "Cliente.email");

        assertThatThrownBy(() -> migrator(v2, 10).reindexSearch(spec)).isInstanceOf(CriptaException.class)
                .hasMessageContaining("tenant key");
        var result = migrator(v2, 1).reindexSearch(spec, "tenant", new TenantCipher(v2, store));

        assertThat(result.updated()).isEqualTo(2);
        BlindIndexer indexer = new BlindIndexer(v2);
        assertThat(column("email_search", 1)).isEqualTo(indexer.searchTokens("Cliente.email", "Maria da Silva",
                SearchKind.WORD_PREFIXES, Normalize.FOLD, 3, 8, 8));
        assertThat(column("email_search", 2)).isEqualTo(indexer.searchTokens("Cliente.email", "João Souza",
                SearchKind.WORD_PREFIXES, Normalize.FOLD, 3, 8, 8));
        assertThat(column("email_search", 3)).isNull();
    }

    /** A row the application changes between the job's read and write must not be overwritten. */
    @Test
    void neverOverwritesARowChangedWhileTheJobRuns() throws Exception {
        FieldCipher old = new FieldCipher(v1);
        insert(1, old.encrypt("antigo", "Cliente.cpf"), null, null, null);
        StaticKeyProvider v2 = rotated(v1);
        String fresh = new FieldCipher(v2).encrypt("novo", "Cliente.cpf");
        ColumnMigrator.ConnectionSource racing = () -> {
            Connection real = DriverManager.getConnection(url);
            return (Connection) java.lang.reflect.Proxy.newProxyInstance(getClass().getClassLoader(),
                    new Class<?>[]{Connection.class}, (proxy, method, args) -> {
                        if (method.getName().equals("prepareStatement") && ((String) args[0]).startsWith("update")) {
                            try (Connection app = DriverManager.getConnection(url);
                                 PreparedStatement ps = app.prepareStatement("update cliente set cpf = ? where id = 1")) {
                                ps.setString(1, fresh);
                                ps.executeUpdate();
                            }
                        }
                        try {
                            return method.invoke(real, args);
                        } catch (java.lang.reflect.InvocationTargetException e) {
                            throw e.getCause();
                        }
                    });
        };
        ColumnMigrator migrator = new ColumnMigrator(racing, new FieldCipher(v2), null, null, 10);

        var result = migrator.reencrypt(new ColumnMigrator.ReencryptSpec("cliente", "id", "cpf", "Cliente.cpf",
                ColumnMigrator.Mode.RANDOMIZED, false, false));

        assertThat(result).isEqualTo(new ColumnMigrator.Result(1, 0, 1));
        assertThat(column("cpf", 1)).isEqualTo(fresh);
    }

    @Test
    void statusCountsKeysAndPlaintextAndListenerSeesBatches() throws Exception {
        FieldCipher old = new FieldCipher(v1);
        for (long id = 1; id <= 5; id++) {
            insert(id, old.encrypt("c" + id, "Cliente.cpf"), null, null, null);
        }
        insert(6, "texto puro", null, null, null);
        StaticKeyProvider v2 = rotated(v1);
        ColumnMigrator migrator = migrator(v2, 2);
        var spec = new ColumnMigrator.ReencryptSpec("cliente", "id", "cpf", "Cliente.cpf",
                ColumnMigrator.Mode.RANDOMIZED, false, true);

        assertThat(migrator.status(spec)).isEqualTo(new ColumnMigrator.KeyStatus(6, 0, 5, 1));
        java.util.List<ColumnMigrator.Result> batches = new java.util.ArrayList<>();
        migrator.reencrypt(spec, batches::add);

        assertThat(batches).hasSize(3).last().extracting(ColumnMigrator.Result::scanned).isEqualTo(6L);
        assertThat(migrator.status(spec)).isEqualTo(new ColumnMigrator.KeyStatus(6, 6, 0, 0));
        assertThat(migrator.status(spec).upToDate()).isTrue();
    }

    @Test
    void rejectsSqlInjectionInIdentifiers() {
        assertThatThrownBy(() -> new ColumnMigrator.ReencryptSpec("cliente; drop table x", "id", "cpf", "c",
                ColumnMigrator.Mode.RANDOMIZED, false, false)).hasMessageContaining("Invalid SQL identifier");
    }
}
