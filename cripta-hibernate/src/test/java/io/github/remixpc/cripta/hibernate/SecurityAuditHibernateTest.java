package io.github.remixpc.cripta.hibernate;

import io.github.remixpc.cripta.CriptaException;
import io.github.remixpc.cripta.DeterministicCipher;
import io.github.remixpc.cripta.FieldCipher;
import io.github.remixpc.cripta.JdbcSubjectKeyStore;
import io.github.remixpc.cripta.Keysets;
import io.github.remixpc.cripta.Purpose;
import io.github.remixpc.cripta.StaticKeyProvider;
import io.github.remixpc.cripta.TenantCipher;
import org.hibernate.SessionFactory;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import java.sql.DriverManager;
import java.time.Clock;
import java.time.Duration;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * Security audit, December 2026 (see docs/security-audit-2026-12.md), finding A10: with tenant keys on and
 * {@code cripta.tenants.strict=false} (the default), a value under the application key is accepted in any tenant's
 * row, so such values can be moved between tenants without detection. Mitigated: each context where that happens is
 * logged once as a warning, so operators know strict mode is not yet safe to turn on, and strict mode rejects it.
 */
class SecurityAuditHibernateTest {
    static SessionFactory sf;
    static FieldCipher appKey;

    @BeforeAll
    static void setUp() {
        StaticKeyProvider.Builder keys = StaticKeyProvider.builder();
        for (Purpose p : Purpose.values()) {
            keys.keyset(p, Keysets.generate(p));
        }
        StaticKeyProvider provider = keys.build();
        appKey = new FieldCipher(provider);
        CriptaRegistry.register(appKey);
        CriptaRegistry.register(new DeterministicCipher(provider));
        var store = new JdbcSubjectKeyStore(() -> DriverManager.getConnection("jdbc:h2:mem:audit-tk;DB_CLOSE_DELAY=-1"),
                "cripta_tenant_key");
        store.createTableIfMissing();
        CriptaRegistry.register(new TenantCipher(provider, store, Duration.ZERO, Clock.systemUTC()));
        sf = EncryptedTypeTest.config().addAnnotatedClass(Pedido.class).buildSessionFactory();
    }

    @AfterEach
    void notStrict() {
        CriptaRegistry.setTenantStrict(false);
    }

    @AfterAll
    static void tearDown() {
        sf.close();
        CriptaRegistry.register((TenantCipher) null);
    }

    private Long save(String tenant) {
        Pedido p = new Pedido();
        p.obs = "da " + tenant;
        p.codigo = "PED-" + tenant + System.nanoTime();
        try (var s = sf.withOptions().tenantIdentifier((Object) tenant).openSession()) {
            s.inTransaction(tx -> s.persist(p));
        }
        return p.id;
    }

    /** What someone with write access to the database does: put an app-key value (e.g. a legacy row) into a row. */
    private void plant(Long id, String value) {
        try (var s = sf.withOptions().tenantIdentifier((Object) "any").openSession()) {
            s.inTransaction(tx -> s.createNativeMutationQuery("update Pedido set obs = :v where id = :id")
                    .setParameter("v", value).setParameter("id", id).executeUpdate());
        }
    }

    private String loadObs(String tenant, Long id) {
        try (var s = sf.withOptions().tenantIdentifier((Object) tenant).openSession()) {
            return s.find(Pedido.class, id).obs;
        }
    }

    @Test
    void a10_appKeyValueIsAcceptedInAnyTenantsRowWhenNotStrict() {
        Long globexRow = save("globex");
        String legacyValueOfAcme = appKey.encrypt("dado legado da acme", "Pedido.obs");
        plant(globexRow, legacyValueOfAcme);

        assertThat(loadObs("globex", globexRow)).isEqualTo("dado legado da acme");
        // Fix: still accepted (legacy data must keep loading), but reported once per context.
        assertThat(EncryptedType.appKeyFallbackContexts()).contains("Pedido.obs");
    }

    @Test
    void a10_strictModeRejectsIt() {
        CriptaRegistry.setTenantStrict(true);
        Long globexRow = save("globex");
        plant(globexRow, appKey.encrypt("dado legado da acme", "Pedido.obs"));

        assertThatThrownBy(() -> loadObs("globex", globexRow)).isInstanceOf(CriptaException.class)
                .hasMessageContaining("strict");
    }
}
