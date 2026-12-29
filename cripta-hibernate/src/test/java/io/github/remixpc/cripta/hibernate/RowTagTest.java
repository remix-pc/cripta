package io.github.remixpc.cripta.hibernate;

import io.github.remixpc.cripta.BlindIndexer;
import io.github.remixpc.cripta.CriptaException;
import io.github.remixpc.cripta.DeterministicCipher;
import io.github.remixpc.cripta.FieldCipher;
import io.github.remixpc.cripta.Keysets;
import io.github.remixpc.cripta.Purpose;
import io.github.remixpc.cripta.RowTagger;
import io.github.remixpc.cripta.StaticKeyProvider;
import org.hibernate.SessionFactory;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import java.time.LocalDate;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class RowTagTest {
    static SessionFactory sf;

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
        CriptaRegistry.register(new RowTagger(provider));
        sf = EncryptedTypeTest.config().addAnnotatedClass(Prontuario.class).addAnnotatedClass(ProntuarioLegado.class)
                .addAnnotatedClass(ComIdentity.class).buildSessionFactory();
    }

    @AfterAll
    static void tearDown() {
        sf.close();
    }

    private Long save(String diagnostico) {
        Prontuario p = new Prontuario();
        p.nome = "Paciente";
        p.diagnostico = diagnostico;
        p.exame = new byte[]{9, 8};
        p.data = LocalDate.of(2026, 1, 2);
        sf.inTransaction(s -> s.persist(p));
        return p.id;
    }

    private Prontuario load(Long id) {
        return sf.fromSession(s -> s.find(Prontuario.class, id));
    }

    private void sql(String statement) {
        sf.inTransaction(s -> s.createNativeMutationQuery(statement).executeUpdate());
    }

    @Test
    void tagsOnInsertAndVerifiesOnLoad() {
        Long id = save("CID F32");

        Prontuario loaded = load(id);
        assertThat(loaded.diagnostico).isEqualTo("CID F32");
        assertThat(loaded.rowTag).hasSize(43);
    }

    @Test
    void detectsValuesSwappedBetweenRows() {
        Long a = save("CID F32");
        Long b = save("CID J45");

        sql("update Prontuario set diagnostico = (select diagnostico from Prontuario where id = " + b + ") where id = " + a);

        assertThatThrownBy(() -> load(a)).isInstanceOf(RowTamperedException.class)
                .hasMessageContaining("Prontuario").hasMessageNotContaining("id=").hasMessageNotContaining("CID");
        assertThat(load(b).diagnostico).isEqualTo("CID J45");
    }

    @Test
    void detectsWholeRowCopiedOverAnother() {
        Long a = save("CID F32");
        Long b = save("CID J45");

        sql("update Prontuario set (diagnostico, exame, data, rowTag) = "
                + "(select diagnostico, exame, data, rowTag from Prontuario where id = " + b + ") where id = " + a);

        assertThatThrownBy(() -> load(a)).isInstanceOf(RowTamperedException.class);
    }

    @Test
    void deletedTagFailsAndUpdatesRetag() {
        Long id = save("CID F32");
        sf.inTransaction(s -> s.find(Prontuario.class, id).diagnostico = "CID F33");
        assertThat(load(id).diagnostico).isEqualTo("CID F33");

        sql("update Prontuario set rowTag = null where id = " + id);
        assertThatThrownBy(() -> load(id)).isInstanceOf(RowTamperedException.class);
    }

    @Test
    void allowMissingAdoptsExistingRows() {
        sql("insert into ProntuarioLegado (id, diagnostico, rowTag) values (1, '"
                + CriptaRegistry.fieldCipher().encrypt("antigo", "ProntuarioLegado.diagnostico") + "', null)");

        sf.inTransaction(s -> {
            ProntuarioLegado p = s.find(ProntuarioLegado.class, 1L);
            assertThat(p.diagnostico).isEqualTo("antigo");
            RowTags.refresh(p);
        });

        assertThat(sf.fromSession(s -> s.find(ProntuarioLegado.class, 1L)).rowTag).hasSize(43);
    }

    @Test
    void identityIdsFailWithAClearMessage() {
        ComIdentity c = new ComIdentity();
        c.segredo = "x";

        assertThatThrownBy(() -> sf.inTransaction(s -> s.persist(c)))
                .hasMessageContaining("SEQUENCE or UUID");
    }

    @Test
    void missingListenerFailsAtStartup() {
        assertThatThrownBy(() -> EncryptedTypeTest.config().addAnnotatedClass(RowTagSemListener.class)
                .buildSessionFactory()).isInstanceOf(CriptaException.class).hasMessageContaining("CriptaListener");
    }
}
