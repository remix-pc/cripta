package io.github.remixpc.cripta.quarkus.deployment;

import io.github.remixpc.cripta.BlindIndexer;
import io.github.remixpc.cripta.CriptaTenant;
import io.github.remixpc.cripta.Normalize;
import io.github.remixpc.cripta.Purpose;
import io.github.remixpc.cripta.SubjectCipher;
import io.github.remixpc.cripta.TenantCipher;
import io.github.remixpc.cripta.hibernate.rotation.CriptaRotation;
import io.quarkus.narayana.jta.QuarkusTransaction;
import io.quarkus.test.QuarkusExtensionTest;
import jakarta.inject.Inject;
import jakarta.persistence.EntityManager;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;

import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/** Tenant and subject keys, and the rotation jobs, in a Quarkus app. */
class RotationExtensionTest {
    @RegisterExtension
    static final QuarkusExtensionTest app = TestKeys.withKeys(new QuarkusExtensionTest()
                    .withApplicationRoot(jar -> jar.addClasses(Pedido.class, TestKeys.class)), Purpose.AEAD, Purpose.MAC)
            .overrideConfigKey("cripta.tenants.enabled", "true")
            .overrideConfigKey("cripta.subjects.enabled", "true")
            .overrideConfigKey("cripta.rotation.pause", "0ms");

    @Inject EntityManager em;
    @Inject CriptaRotation rotation;
    @Inject BlindIndexer indexer;
    @Inject TenantCipher tenants;
    @Inject SubjectCipher subjects;

    private Pedido save(String loja, String nota, String email) {
        Pedido p = new Pedido();
        p.loja = loja;
        p.nota = nota;
        p.email = email;
        CriptaTenant.run(loja, () -> QuarkusTransaction.requiringNew().run(() -> em.persist(p)));
        return p;
    }

    private String raw(String column, Long id) {
        return QuarkusTransaction.requiringNew().call(() -> (String) em
                .createNativeQuery("select " + column + " from Pedido where id = ?1").setParameter(1, id)
                .getSingleResult());
    }

    private void awaitJob() throws InterruptedException {
        long deadline = System.currentTimeMillis() + 30_000;
        while (!Set.of("done", "failed").contains(rotation.job().state())) {
            assertThat(System.currentTimeMillis()).isLessThan(deadline);
            Thread.sleep(20);
        }
        assertThat(rotation.job().state()).isEqualTo("done");
    }

    @Test
    void tenantValuesUseTheTenantKeyAndSurviveATenantRotation() throws Exception {
        Pedido p = save("loja-a", "entregar à tarde", "a@x.com");
        String before = raw("nota", p.id);
        assertThat(before).startsWith("cripta1t:").doesNotContain("tarde");

        assertThat(rotation.startTenantRotation("loja-a")).isTrue();
        awaitJob();

        assertThat(raw("nota", p.id)).startsWith("cripta1t:").isNotEqualTo(before);
        Pedido loaded = CriptaTenant.call("loja-a", () -> QuarkusTransaction.requiringNew()
                .call(() -> em.find(Pedido.class, p.id)));
        assertThat(loaded.nota).isEqualTo("entregar à tarde");
    }

    @Test
    void reindexJobRecomputesBlindIndexes() throws Exception {
        Pedido p = save("loja-b", "nota", " Bia@X.com");
        String expected = indexer.index("Pedido.email", "bia@x.com", Normalize.LOWER_TRIM);
        assertThat(raw("emailBidx", p.id)).isEqualTo(expected);
        QuarkusTransaction.requiringNew().run(() -> em
                .createNativeQuery("update Pedido set emailBidx = 'stale' where id = ?1").setParameter(1, p.id)
                .executeUpdate());

        assertThat(rotation.indexes()).anyMatch(i -> i.indexColumn().equalsIgnoreCase("emailBidx"));
        assertThat(rotation.startReindex()).isTrue();
        awaitJob();

        assertThat(raw("emailBidx", p.id)).isEqualTo(expected);
    }

    @Test
    void subjectKeysAreInjectable() {
        String stored = subjects.encrypt("pessoa-1", "segredo", "Teste.campo");
        assertThat(subjects.decrypt("pessoa-1", stored, "Teste.campo")).isEqualTo("segredo");
        assertThat(subjects.forget("pessoa-1")).isTrue();
        assertThatThrownBy(() -> subjects.decrypt("pessoa-1", stored, "Teste.campo"))
                .isInstanceOf(SubjectCipher.SubjectForgottenException.class);
        assertThat(tenants.keyWrapStatus()).isNotNull();
    }
}
