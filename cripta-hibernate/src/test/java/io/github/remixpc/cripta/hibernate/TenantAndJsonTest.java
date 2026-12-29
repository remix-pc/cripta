package io.github.remixpc.cripta.hibernate;

import io.github.remixpc.cripta.CriptaException;
import io.github.remixpc.cripta.CriptaTenant;
import io.github.remixpc.cripta.DeterministicCipher;
import io.github.remixpc.cripta.FieldCipher;
import io.github.remixpc.cripta.JdbcSubjectKeyStore;
import io.github.remixpc.cripta.Keysets;
import io.github.remixpc.cripta.Purpose;
import io.github.remixpc.cripta.StaticKeyProvider;
import io.github.remixpc.cripta.TenantCipher;
import org.hibernate.SessionFactory;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import java.sql.DriverManager;
import java.time.Clock;
import java.time.Duration;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class TenantAndJsonTest {
    static SessionFactory sf;
    static TenantCipher tenants;
    /** No Hibernate multi-tenancy: the tenant comes from CriptaTenant. */
    static SessionFactory plain;

    @BeforeAll
    static void setUp() {
        StaticKeyProvider.Builder keys = StaticKeyProvider.builder();
        for (Purpose p : Purpose.values()) {
            keys.keyset(p, Keysets.generate(p));
        }
        StaticKeyProvider provider = keys.build();
        CriptaRegistry.register(new FieldCipher(provider));
        CriptaRegistry.register(new DeterministicCipher(provider));
        var store = new JdbcSubjectKeyStore(() -> DriverManager.getConnection("jdbc:h2:mem:tk;DB_CLOSE_DELAY=-1"),
                "cripta_tenant_key");
        store.createTableIfMissing();
        tenants = new TenantCipher(provider, store, Duration.ZERO, Clock.systemUTC());
        CriptaRegistry.register(tenants);
        sf = EncryptedTypeTest.config().addAnnotatedClass(Pedido.class).buildSessionFactory();
        plain = EncryptedTypeTest.config().addAnnotatedClass(Nota.class).buildSessionFactory();
    }

    @AfterAll
    static void tearDown() {
        sf.close();
        plain.close();
        CriptaRegistry.register((TenantCipher) null);
    }

    private Long save(String tenant) {
        Pedido p = new Pedido();
        p.obs = "entregar de tarde";
        p.endereco = new Pedido.Endereco("Rua A", "01000-000");
        p.tags.addAll(List.of("vip", "fragil"));
        p.itens = Map.of("caneta", 3);
        p.codigo = "PED-" + tenant;
        try (var s = sf.withOptions().tenantIdentifier((Object) tenant).openSession()) {
            s.inTransaction(tx -> s.persist(p));
        }
        return p.id;
    }

    private Object raw(String column, Long id) {
        try (var s = sf.withOptions().tenantIdentifier((Object) "any").openSession()) {
            return s.createNativeQuery("select " + column + " from Pedido where id = :id", Object.class)
                    .setParameter("id", id).getSingleResult();
        }
    }

    private Pedido load(String tenant, Long id) {
        try (var s = sf.withOptions().tenantIdentifier((Object) tenant).openSession()) {
            return s.find(Pedido.class, id);
        }
    }

    @Test
    void complexTypesAreStoredAsEncryptedJsonUnderTheTenantKey() {
        Long id = save("acme");

        assertThat((String) raw("endereco", id)).startsWith("cripta1t:").doesNotContain("Rua");
        assertThat((String) raw("tags", id)).startsWith("cripta1t:").doesNotContain("vip");
        assertThat((String) raw("codigo", id)).startsWith("cripta1d:");
        Pedido p = load("acme", id);
        assertThat(p.endereco).isEqualTo(new Pedido.Endereco("Rua A", "01000-000"));
        assertThat(p.tags).containsExactly("vip", "fragil");
        assertThat(p.itens).containsEntry("caneta", 3);
        assertThat(p.obs).isEqualTo("entregar de tarde");
    }

    @Test
    void anotherTenantsKeyCannotReadTheValue() {
        Long id = save("acme");
        String ct = (String) raw("obs", id);

        assertThatThrownBy(() -> tenants.decrypt("globex", ct, "Pedido.obs")).isInstanceOf(CriptaException.class);
        assertThat(tenants.decrypt("acme", ct, "Pedido.obs")).isEqualTo("entregar de tarde");
    }

    @Test
    void forgettingATenantShredsItsRows() {
        Long id = save("initech");
        tenants.forget("initech");

        assertThatThrownBy(() -> load("initech", id)).isInstanceOf(TenantCipher.TenantKeyMissingException.class);
    }

    @Test
    void jsonValuesAreDirtyCheckedByContent() {
        Long id = save("acme");
        Object before = raw("endereco", id);

        try (var s = sf.withOptions().tenantIdentifier((Object) "acme").openSession()) {
            s.inTransaction(tx -> s.find(Pedido.class, id).obs = "entregar de tarde");
        }
        assertThat(raw("endereco", id)).isEqualTo(before);

        try (var s = sf.withOptions().tenantIdentifier((Object) "acme").openSession()) {
            s.inTransaction(tx -> s.find(Pedido.class, id).tags.add("novo"));
        }
        assertThat(load("acme", id).tags).containsExactly("vip", "fragil", "novo");
    }

    @Test
    void strictModeRefusesValuesUnderTheApplicationKey() {
        Long id = save("acme");
        String appKeyValue = CriptaRegistry.fieldCipher().encrypt("plantada", "Pedido.obs");
        try (var s = sf.withOptions().tenantIdentifier((Object) "any").openSession()) {
            s.inTransaction(tx -> s.createNativeMutationQuery("update Pedido set obs = :v where id = :id")
                    .setParameter("v", appKeyValue).setParameter("id", id).executeUpdate());
        }
        assertThat(load("acme", id).obs).isEqualTo("plantada"); // lenient default, for migrations

        CriptaRegistry.setTenantStrict(true);
        try {
            assertThatThrownBy(() -> load("acme", id)).hasMessageContaining("not under a tenant key");
        } finally {
            CriptaRegistry.setTenantStrict(false);
        }
    }

    @Test
    void withoutHibernateTenancyTheThreadTenantIsUsed() throws Exception {
        Nota n = new Nota();
        n.texto = "oi";
        assertThatThrownBy(() -> plain.inTransaction(s -> s.persist(n))).hasMessageContaining("No current tenant");
        Nota ok = new Nota();
        ok.texto = "oi";

        CriptaTenant.run("acme", () -> plain.inTransaction(s -> s.persist(ok)));
        String loaded = CriptaTenant.call("acme", () -> plain.fromSession(s -> s.find(Nota.class, ok.id).texto));
        assertThat(loaded).isEqualTo("oi");
    }
}
