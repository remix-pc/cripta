package io.github.remixpc.cripta.hibernate;

import io.github.remixpc.cripta.CriptaException;
import io.github.remixpc.cripta.FieldCipher;
import io.github.remixpc.cripta.Keysets;
import io.github.remixpc.cripta.Purpose;
import io.github.remixpc.cripta.StaticKeyProvider;
import org.hibernate.SessionFactory;
import org.hibernate.cfg.Configuration;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import java.io.Serializable;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class EncryptedTypeTest {
    static SessionFactory sf;

    @BeforeAll
    static void setUp() {
        CriptaRegistry.register(new FieldCipher(StaticKeyProvider.builder()
                .keyset(Purpose.AEAD, Keysets.generate(Purpose.AEAD)).build()));
        sf = new Configuration()
                .addAnnotatedClass(Paciente.class)
                .setProperty("hibernate.connection.url", "jdbc:h2:mem:cripta;DB_CLOSE_DELAY=-1")
                .setProperty("hibernate.hbm2ddl.auto", "create-drop")
                .setProperty("hibernate.generate_statistics", "true")
                .buildSessionFactory();
    }

    @AfterAll
    static void tearDown() {
        sf.close();
    }

    private Long save(String cpf) {
        Paciente p = new Paciente();
        p.nome = "Maria";
        p.cpf = cpf;
        p.diagnostico = "CID J45";
        p.exame = new byte[]{1, 2, 3};
        sf.inTransaction(s -> s.persist(p));
        return p.id;
    }

    private Object raw(String column, Long id) {
        return sf.fromSession(s -> s.createNativeQuery(
                "select " + column + " from Paciente where id = :id", Object.class)
                .setParameter("id", id).getSingleResult());
    }

    @Test
    void storesCiphertextAndReadsPlaintext() {
        Long id = save("123.456.789-09");

        assertThat((String) raw("cpf", id)).startsWith("cripta1:").doesNotContain("123.456");
        assertThat((String) raw("diagnostico", id)).startsWith("cripta1:");
        assertThat((byte[]) raw("exame", id)).hasSizeGreaterThan(3).startsWith((byte) 1);

        Paciente loaded = sf.fromSession(s -> s.find(Paciente.class, id));
        assertThat(loaded.cpf).isEqualTo("123.456.789-09");
        assertThat(loaded.diagnostico).isEqualTo("CID J45");
        assertThat(loaded.exame).containsExactly(1, 2, 3);
    }

    @Test
    void nullsStayNull() {
        Long id = save(null);

        assertThat(raw("cpf", id)).isNull();
        assertThat(sf.fromSession(s -> s.find(Paciente.class, id)).cpf).isNull();
    }

    @Test
    void updatingAnotherFieldDoesNotReencrypt() {
        Long id = save("111.222.333-44");
        Object before = raw("cpf", id);
        Object exameBefore = raw("exame", id);

        sf.inTransaction(s -> s.find(Paciente.class, id).nome = "Maria Silva");

        assertThat(raw("cpf", id)).isEqualTo(before);
        assertThat((byte[]) raw("exame", id)).isEqualTo((byte[]) exameBefore);
    }

    @Test
    void readingDoesNotTriggerUpdates() {
        Long id = save("555.666.777-88");
        long updatesBefore = sf.getStatistics().getEntityUpdateCount();

        sf.inTransaction(s -> s.find(Paciente.class, id));

        assertThat(sf.getStatistics().getEntityUpdateCount()).isEqualTo(updatesBefore);
    }

    @Test
    void valueCopiedToAnotherColumnDoesNotDecrypt() {
        Long id = save("999.888.777-66");
        sf.inTransaction(s -> s.createNativeMutationQuery(
                "update Paciente set diagnostico = cpf where id = :id").setParameter("id", id).executeUpdate());

        assertThatThrownBy(() -> sf.fromSession(s -> s.find(Paciente.class, id)))
                .isInstanceOf(CriptaException.class);
    }

    @Test
    void defaultContextIsEntityDotField() {
        EncryptedType type = new EncryptedType("Paciente.cpf", false);
        String stored = (String) type.disassemble("x");

        assertThat(stored).startsWith("cripta1:");
        assertThat(type.assemble((Serializable) stored, null)).isEqualTo("x");
        assertThat(CriptaRegistry.cipher().decrypt(stored, "Paciente.cpf")).isEqualTo("x");
    }
}
