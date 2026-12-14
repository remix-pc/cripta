package io.github.remixpc.cripta.quarkus.deployment;

import io.github.remixpc.cripta.BlindIndexer;
import io.github.remixpc.cripta.FieldCipher;
import io.github.remixpc.cripta.Normalize;
import io.github.remixpc.cripta.PasswordHasher;
import io.github.remixpc.cripta.Purpose;
import io.github.remixpc.cripta.hibernate.CriptaRegistry;
import io.quarkus.narayana.jta.QuarkusTransaction;
import io.quarkus.test.QuarkusExtensionTest;
import jakarta.inject.Inject;
import jakarta.persistence.EntityManager;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;

import java.time.LocalDate;

import static org.assertj.core.api.Assertions.assertThat;

class CriptaExtensionTest {
    @RegisterExtension
    static final QuarkusExtensionTest app = TestKeys.withKeys(new QuarkusExtensionTest()
            .withApplicationRoot(jar -> jar.addClasses(Cliente.class, TestKeys.class)), Purpose.AEAD, Purpose.MAC);

    @Inject EntityManager em;
    @Inject FieldCipher cipher;
    @Inject BlindIndexer indexer;
    @Inject PasswordHasher passwords;

    @Test
    void encryptsColumnsAndFindsByBlindIndex() {
        Cliente c = new Cliente();
        c.cpf = "123.456.789-09";
        c.email = " Maria@X.com";
        c.nascimento = LocalDate.of(1990, 5, 1);
        QuarkusTransaction.requiringNew().run(() -> em.persist(c));

        QuarkusTransaction.requiringNew().run(() -> {
            Object[] raw = (Object[]) em.createNativeQuery("select cpf, nascimento, emailBidx from Cliente where id = ?1")
                    .setParameter(1, c.id).getSingleResult();
            assertThat((String) raw[0]).startsWith("cripta1:").doesNotContain("123.456");
            assertThat(cipher.decrypt((String) raw[0], "Cliente.cpf")).isEqualTo("123.456.789-09");
            assertThat((String) raw[1]).startsWith("cripta1:").doesNotContain("1990");
            assertThat(raw[2]).isEqualTo(indexer.index("Cliente.email", "maria@x.com", Normalize.LOWER_TRIM));

            Cliente loaded = em.createQuery("from Cliente where emailBidx = :b", Cliente.class)
                    .setParameter("b", indexer.index("Cliente.email", "MARIA@x.com ", Normalize.LOWER_TRIM))
                    .getSingleResult();
            assertThat(loaded.cpf).isEqualTo("123.456.789-09");
            assertThat(loaded.nascimento).isEqualTo(LocalDate.of(1990, 5, 1));
        });
    }

    @Test
    void hibernateIntegrationRanAtStartup() {
        assertThat(CriptaRegistry.encryptedColumns())
                .anyMatch(col -> col.context().equals("Cliente.cpf") && col.table().equalsIgnoreCase("Cliente"));
    }

    @Test
    void otherServicesAreInjectable() {
        String hash = passwords.hash("senha forte");
        assertThat(passwords.verify("senha forte", hash)).isTrue();
    }
}
