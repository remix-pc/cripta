package io.github.remixpc.cripta;

import com.google.crypto.tink.KeysetHandle;
import org.junit.jupiter.api.Test;

import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.Statement;
import java.time.Clock;
import java.time.Duration;
import java.util.concurrent.atomic.AtomicInteger;

import static org.assertj.core.api.Assertions.assertThat;

class TenantKeyRotationTest {
    static final AtomicInteger DB = new AtomicInteger();
    final String url = "jdbc:h2:mem:tkr" + DB.incrementAndGet() + ";DB_CLOSE_DELAY=-1";
    final ColumnMigrator.ConnectionSource connections = () -> DriverManager.getConnection(url);
    final JdbcSubjectKeyStore store = new JdbcSubjectKeyStore(connections, "cripta_tenant_key");
    {
        store.createTableIfMissing();
    }

    private static StaticKeyProvider withAead(StaticKeyProvider base, KeysetHandle aead) {
        StaticKeyProvider.Builder b = StaticKeyProvider.builder();
        for (Purpose p : Purpose.values()) {
            b.keyset(p, p == Purpose.AEAD ? aead : base.keyset(p));
        }
        return b.build();
    }

    private TenantCipher cipher(KeyProvider keys) {
        return new TenantCipher(keys, store, Duration.ZERO, Clock.systemUTC());
    }

    @Test
    void rewrappingLetsTheOldApplicationKeyGo() throws Exception {
        StaticKeyProvider v1 = TestKeys.all();
        String acme = cipher(v1).encrypt("acme", "segredo", "c");
        String globex = cipher(v1).encrypt("globex", "outro", "c");

        KeysetHandle rotated = Keysets.rotate(v1.keyset(Purpose.AEAD), Purpose.AEAD);
        TenantCipher v2 = cipher(withAead(v1, rotated));
        assertThat(v2.keyWrapStatus()).isEqualTo(new KeyWrapStatus(2, 0, 2));

        assertThat(v2.rewrapKeys()).isEqualTo(2);
        assertThat(v2.rewrapKeys()).isZero();
        assertThat(v2.keyWrapStatus()).isEqualTo(new KeyWrapStatus(2, 2, 0));

        KeysetHandle onlyNew = KeysetHandle.newBuilder(rotated).deleteAt(0).build();
        TenantCipher v3 = cipher(withAead(v1, onlyNew));
        assertThat(v3.decrypt("acme", acme, "c")).isEqualTo("segredo");
        assertThat(v3.decrypt("globex", globex, "c")).isEqualTo("outro");
    }

    @Test
    void rotatingATenantKeyAndReencryptingOnlyItsRows() throws Exception {
        StaticKeyProvider keys = TestKeys.all();
        TenantCipher tenants = cipher(keys);
        try (Connection c = connections.get(); Statement s = c.createStatement()) {
            s.execute("create table fatura (id bigint primary key, tenant varchar(64), obs varchar(1024))");
        }
        insert(1, "acme", tenants.encrypt("acme", "a1", "Fatura.obs"));
        insert(2, "globex", tenants.encrypt("globex", "g1", "Fatura.obs"));
        insert(3, "acme", new FieldCipher(keys).encrypt("app-key", "Fatura.obs"));
        String acmeBefore = obs(1);
        String globexBefore = obs(2);

        tenants.rotate("acme");
        assertThat(tenants.usesPrimaryKey("acme", acmeBefore)).isFalse();
        assertThat(tenants.decrypt("acme", acmeBefore, "Fatura.obs")).isEqualTo("a1");

        var spec = new ColumnMigrator.ReencryptSpec("fatura", "id", "obs", "Fatura.obs",
                ColumnMigrator.Mode.RANDOMIZED, false, false);
        var migrator = new ColumnMigrator(connections, new FieldCipher(keys), null, null, 100);
        ColumnMigrator.Result result = migrator.reencryptTenantValues(spec, "tenant", "acme", tenants,
                ColumnMigrator.BatchListener.NONE);

        assertThat(result.updated()).isEqualTo(1);
        assertThat(tenants.usesPrimaryKey("acme", obs(1))).isTrue();
        assertThat(tenants.decrypt("acme", obs(1), "Fatura.obs")).isEqualTo("a1");
        assertThat(obs(2)).isEqualTo(globexBefore);
        assertThat(migrator.reencryptTenantValues(spec, "tenant", null, tenants, ColumnMigrator.BatchListener.NONE)
                .updated()).isZero();
    }

    private void insert(long id, String tenant, String obs) throws Exception {
        try (Connection c = connections.get();
             PreparedStatement ps = c.prepareStatement("insert into fatura values (?, ?, ?)")) {
            ps.setLong(1, id);
            ps.setString(2, tenant);
            ps.setString(3, obs);
            ps.executeUpdate();
        }
    }

    private String obs(long id) throws Exception {
        try (Connection c = connections.get();
             PreparedStatement ps = c.prepareStatement("select obs from fatura where id = ?")) {
            ps.setLong(1, id);
            try (ResultSet rs = ps.executeQuery()) {
                rs.next();
                return rs.getString(1);
            }
        }
    }
}
