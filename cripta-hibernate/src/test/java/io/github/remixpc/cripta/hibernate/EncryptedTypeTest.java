package io.github.remixpc.cripta.hibernate;

import io.github.remixpc.cripta.BlindIndexer;
import io.github.remixpc.cripta.CriptaException;
import io.github.remixpc.cripta.DeterministicCipher;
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
import java.math.BigDecimal;
import java.time.LocalDate;
import java.util.concurrent.atomic.AtomicInteger;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class EncryptedTypeTest {
    static SessionFactory sf;
    static final AtomicInteger SEQ = new AtomicInteger();

    @BeforeAll
    static void setUp() {
        StaticKeyProvider.Builder keys = StaticKeyProvider.builder();
        for (Purpose p : Purpose.values()) {
            keys.keyset(p, Keysets.generate(p));
        }
        StaticKeyProvider provider = keys.build();
        CriptaRegistry.register(new FieldCipher(provider));
        CriptaRegistry.register(new DeterministicCipher(provider));
        CriptaRegistry.register(new BlindIndexer(provider));
        sf = config().addAnnotatedClass(Paciente.class).buildSessionFactory();
    }

    static Configuration config() {
        return new Configuration()
                .setProperty("hibernate.connection.url", "jdbc:h2:mem:cripta" + SEQ.incrementAndGet() + ";DB_CLOSE_DELAY=-1")
                .setProperty("hibernate.hbm2ddl.auto", "create-drop")
                .setProperty("hibernate.generate_statistics", "true");
    }

    @AfterAll
    static void tearDown() {
        sf.close();
    }

    private Long save(String cpf) {
        return save(cpf, "Maria@Exemplo.com", "SUS-" + SEQ.incrementAndGet());
    }

    private Long save(String cpf, String email, String sus) {
        Paciente p = new Paciente();
        p.nome = "Maria";
        p.cpf = cpf;
        p.diagnostico = "CID J45";
        p.exame = new byte[]{1, 2, 3};
        p.email = email;
        p.cartaoSus = sus;
        p.nascimento = LocalDate.of(1990, 5, 17);
        p.renda = new BigDecimal("4500.50");
        p.filhos = 2;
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
    void extraTypesRoundTripEncrypted() {
        Long id = save("1");

        assertThat((String) raw("nascimento", id)).startsWith("cripta1:");
        assertThat((String) raw("renda", id)).startsWith("cripta1:");
        assertThat((String) raw("filhos", id)).startsWith("cripta1:");
        Paciente loaded = sf.fromSession(s -> s.find(Paciente.class, id));
        assertThat(loaded.nascimento).isEqualTo(LocalDate.of(1990, 5, 17));
        assertThat(loaded.renda).isEqualByComparingTo("4500.50");
        assertThat(loaded.filhos).isEqualTo(2);
    }

    @Test
    void nullsStayNull() {
        Paciente p = new Paciente();
        sf.inTransaction(s -> s.persist(p));

        assertThat(raw("cpf", p.id)).isNull();
        assertThat(raw("emailBidx", p.id)).isNull();
        assertThat(sf.fromSession(s -> s.find(Paciente.class, p.id)).cpf).isNull();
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
    void deterministicColumnIsSearchableWithEquals() {
        Long id = save("1", "a@b.com", "SUS-898001");

        assertThat((String) raw("cartaoSus", id)).startsWith("cripta1d:").doesNotContain("898001");
        Paciente found = sf.fromSession(s -> s.createSelectionQuery(
                "from Paciente where cartaoSus = :sus", Paciente.class)
                .setParameter("sus", "SUS-898001").getSingleResult());
        assertThat(found.id).isEqualTo(id);
    }

    @Test
    void blindIndexFindsByNormalizedValueAndFollowsUpdates() {
        Long id = save("1", "Joana.Silva@Exemplo.com", "SUS-" + SEQ.incrementAndGet());

        assertThat((String) raw("emailBidx", id)).hasSize(22);
        assertThat(findByEmail(" joana.silva@exemplo.COM ")).isEqualTo(id);

        sf.inTransaction(s -> s.find(Paciente.class, id).email = "joana@novo.com");

        assertThat(findByEmail("joana.silva@exemplo.com")).isNull();
        assertThat(findByEmail("JOANA@novo.com")).isEqualTo(id);
    }

    private Long findByEmail(String email) {
        String bidx = BlindIndexes.of(Paciente.class, "emailBidx", email);
        return sf.fromSession(s -> s.createSelectionQuery(
                "select id from Paciente where emailBidx = :b", Long.class)
                .setParameter("b", bidx).uniqueResult());
    }

    @Test
    void registersEncryptedColumnsAtStartup() {
        assertThat(CriptaRegistry.encryptedColumns())
                .contains(new EncryptedColumn("Paciente", "cpf", "Paciente", "id", "cpf", "Paciente.cpf",
                                Encrypted.Mode.RANDOMIZED, false),
                        new EncryptedColumn("Paciente", "diagnostico", "Paciente", "id", "diagnostico", "prontuario-v1",
                                Encrypted.Mode.RANDOMIZED, false),
                        new EncryptedColumn("Paciente", "exame", "Paciente", "id", "exame", "Paciente.exame",
                                Encrypted.Mode.RANDOMIZED, true),
                        new EncryptedColumn("Paciente", "cartaoSus", "Paciente", "id", "cartaoSus", "Paciente.cartaoSus",
                                Encrypted.Mode.DETERMINISTIC, false))
                .noneMatch(c -> c.entity().equals("Paciente")
                        && (c.property().equals("nome") || c.property().equals("emailBidx"))); // the registry is static: other test classes add theirs
    }

    @Test
    void missingListenerFailsAtStartup() {
        assertThatThrownBy(() -> config().addAnnotatedClass(SemListener.class).buildSessionFactory())
                .hasMessageContaining("CriptaListener");
    }

    @Test
    void cacheFormIsCiphertext() {
        EncryptedType type = new EncryptedType("Paciente.cpf", Codec.STRING, Encrypted.Mode.RANDOMIZED);
        String stored = (String) type.disassemble("x");

        assertThat(stored).startsWith("cripta1:");
        assertThat(type.assemble((Serializable) stored, null)).isEqualTo("x");
        assertThat(CriptaRegistry.fieldCipher().decrypt(stored, "Paciente.cpf#l2-cache")).isEqualTo("x");
        // A value copied from the cache into the column must not decrypt as a column value.
        assertThatThrownBy(() -> CriptaRegistry.fieldCipher().decrypt(stored, "Paciente.cpf"))
                .isInstanceOf(CriptaException.class);
    }
}
