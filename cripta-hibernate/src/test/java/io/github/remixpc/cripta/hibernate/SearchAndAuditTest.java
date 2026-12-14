package io.github.remixpc.cripta.hibernate;

import io.github.remixpc.cripta.BlindIndexer;
import io.github.remixpc.cripta.CriptaAudit;
import io.github.remixpc.cripta.FieldCipher;
import io.github.remixpc.cripta.Keysets;
import io.github.remixpc.cripta.Purpose;
import io.github.remixpc.cripta.StaticKeyProvider;
import org.hibernate.SessionFactory;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;

import static org.assertj.core.api.Assertions.assertThat;

class SearchAndAuditTest {
    static SessionFactory sf;

    @BeforeAll
    static void setUp() {
        StaticKeyProvider.Builder keys = StaticKeyProvider.builder();
        for (Purpose p : Purpose.values()) {
            keys.keyset(p, Keysets.generate(p));
        }
        StaticKeyProvider provider = keys.build();
        CriptaRegistry.register(new FieldCipher(provider));
        CriptaRegistry.register(new BlindIndexer(provider));
        sf = EncryptedTypeTest.config().addAnnotatedClass(Contato.class).buildSessionFactory();
    }

    @AfterAll
    static void tearDown() {
        sf.close();
    }

    @AfterEach
    void auditOff() {
        CriptaAudit.setSink(null);
        CriptaAudit.setPrincipal(null);
    }

    private Long save(String nome) {
        Contato c = new Contato();
        c.nome = nome;
        c.apelido = "x";
        sf.inTransaction(s -> s.persist(c));
        return c.id;
    }

    private List<String> search(String field, String query) {
        List<String> patterns = SearchIndexes.likePatterns(Contato.class, field, query);
        StringBuilder hql = new StringBuilder("from Contato c where 1 = 1");
        for (int i = 0; i < patterns.size(); i++) {
            hql.append(" and c.").append(field).append(" like :p").append(i);
        }
        return sf.fromSession(s -> {
            var q = s.createSelectionQuery(hql.toString(), Contato.class);
            for (int i = 0; i < patterns.size(); i++) {
                q.setParameter("p" + i, patterns.get(i));
            }
            return q.getResultList().stream()
                    .filter(c -> SearchIndexes.matches(Contato.class, field, c.nome, query))
                    .map(c -> c.nome).toList();
        });
    }

    @Test
    void searchesEncryptedNamesByWordPrefixAndByPrefix() {
        save("Maria da Silva");
        save("Mariana Souza");
        save("João Silveira");

        assertThat(search("nomeSearch", "silv")).containsExactlyInAnyOrder("Maria da Silva", "João Silveira");
        assertThat(search("nomeSearch", "mar silva")).containsExactly("Maria da Silva");
        assertThat(search("nomeSearch", "JOAO")).containsExactly("João Silveira");
        assertThat(search("nomePrefix", "maria")).containsExactlyInAnyOrder("Maria da Silva", "Mariana Souza");
        assertThat(search("nomePrefix", "mariana souza")).containsExactly("Mariana Souza"); // longer than 8: filtered
        assertThat(search("nomePrefix", "silva")).isEmpty();
    }

    @Test
    void indexIsUpdatedWhenTheValueChanges() {
        Long id = save("Carlos Pereira");
        sf.inTransaction(s -> s.find(Contato.class, id).nome = "Carla Pereira");

        assertThat(search("nomeSearch", "carlos")).isEmpty();
        assertThat(search("nomeSearch", "carla")).containsExactly("Carla Pereira");
    }

    @Test
    void auditRecordsWhoTouchedWhichEncryptedFieldsWithoutValues() {
        List<CriptaAudit.AccessEvent> events = new CopyOnWriteArrayList<>();
        CriptaAudit.setSink(events::add);
        CriptaAudit.setPrincipal(() -> "ana@empresa");

        Long id = save("Paulo Lima");
        sf.inTransaction(s -> s.find(Contato.class, id).apelido = "pl");
        sf.inTransaction(s -> s.find(Contato.class, id).nome = "Paulo Lima Jr");
        sf.inTransaction(s -> s.remove(s.find(Contato.class, id)));

        assertThat(events).extracting(CriptaAudit.AccessEvent::action).containsExactly(
                CriptaAudit.Action.INSERT, CriptaAudit.Action.READ, CriptaAudit.Action.READ,
                CriptaAudit.Action.UPDATE, CriptaAudit.Action.READ, CriptaAudit.Action.DELETE);
        assertThat(events).allSatisfy(e -> {
            assertThat(e.entity()).isEqualTo("Contato");
            assertThat(e.id()).isEqualTo(String.valueOf(id));
            assertThat(e.fields()).containsExactly("nome");
            assertThat(e.principal()).isEqualTo("ana@empresa");
            assertThat(e.toString()).doesNotContain("Paulo");
        });
    }

    @Test
    void auditOffSendsNothing() {
        List<CriptaAudit.AccessEvent> events = new CopyOnWriteArrayList<>();
        Long id = save("Rita");
        sf.fromSession(s -> s.find(Contato.class, id));
        assertThat(events).isEmpty();
    }
}
