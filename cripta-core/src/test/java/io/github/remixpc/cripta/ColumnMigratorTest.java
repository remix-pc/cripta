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
             PreparedStatement ps = c.prepareStatement("insert into cliente values (?, ?, ?, ?, ?, null)")) {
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
    void rejectsSqlInjectionInIdentifiers() {
        assertThatThrownBy(() -> new ColumnMigrator.ReencryptSpec("cliente; drop table x", "id", "cpf", "c",
                ColumnMigrator.Mode.RANDOMIZED, false, false)).hasMessageContaining("Invalid SQL identifier");
    }
}
