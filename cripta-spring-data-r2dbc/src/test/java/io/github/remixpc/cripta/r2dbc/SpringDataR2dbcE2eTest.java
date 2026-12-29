package io.github.remixpc.cripta.r2dbc;

import io.github.remixpc.cripta.CriptaException;
import io.github.remixpc.cripta.FieldCipher;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.testcontainers.service.connection.ServiceConnection;
import org.springframework.r2dbc.core.DatabaseClient;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import org.testcontainers.postgresql.PostgreSQLContainer;
import reactor.test.StepVerifier;

import static org.assertj.core.api.Assertions.assertThat;

@SpringBootTest(properties = "spring.sql.init.mode=always")
@Testcontainers
class SpringDataR2dbcE2eTest {
    @Container
    @ServiceConnection
    static PostgreSQLContainer postgres = new PostgreSQLContainer("postgres:17-alpine");

    @Autowired R2dbcApp.Pacientes pacientes;
    @Autowired R2dbcApp.Notas notas;
    @Autowired DatabaseClient db;
    @Autowired FieldCipher cipher;

    private String raw(String sql, Long id) {
        return db.sql(sql).bind(0, id).map(row -> row.get(0, String.class)).one().block();
    }

    @Test
    void storesCiphertextAndReturnsPlaintext() {
        R2dbcApp.Paciente p = new R2dbcApp.Paciente("Maria", "123.456.789-09", new byte[]{1, 2, 3});
        R2dbcApp.Paciente saved = pacientes.save(p).block();

        assertThat(saved).isSameAs(p);
        assertThat(p.id).isNotNull();
        assertThat(p.cpf).isEqualTo("123.456.789-09");
        String stored = raw("select cpf from paciente where id = $1", p.id);
        assertThat(stored).startsWith("cripta1:").doesNotContain("123.456");
        assertThat(cipher.decrypt(stored, "Paciente.cpf")).isEqualTo("123.456.789-09"); // same format as JPA and JDBC

        StepVerifier.create(pacientes.findById(p.id))
                .assertNext(loaded -> {
                    assertThat(loaded.cpf).isEqualTo("123.456.789-09");
                    assertThat(loaded.exame).containsExactly(1, 2, 3);
                })
                .verifyComplete();
        StepVerifier.create(pacientes.findByNome("Maria").map(x -> x.cpf))
                .expectNext("123.456.789-09").verifyComplete();
    }

    @Test
    void recordsAndUpdatesWork() {
        R2dbcApp.Nota nota = notas.save(new R2dbcApp.Nota(null, "ana", "texto secreto")).block();
        assertThat(nota.id()).isNotNull();
        assertThat(nota.texto()).isEqualTo("texto secreto");
        assertThat(raw("select texto from nota where id = $1", nota.id())).startsWith("cripta1:");

        notas.save(new R2dbcApp.Nota(nota.id(), "ana", "novo texto")).block();
        StepVerifier.create(notas.findById(nota.id()).map(R2dbcApp.Nota::texto))
                .expectNext("novo texto").verifyComplete();
    }

    @Test
    void valuesMovedFromAnotherColumnFailToLoad() {
        R2dbcApp.Paciente p = pacientes.save(new R2dbcApp.Paciente("Rui", "333", null)).block();
        R2dbcApp.Nota nota = notas.save(new R2dbcApp.Nota(null, "b", "y")).block();
        db.sql("update nota set texto = (select cpf from paciente where id = $1) where id = $2")
                .bind(0, p.id).bind(1, nota.id()).fetch().rowsUpdated().block();

        StepVerifier.create(notas.findById(nota.id()))
                .expectErrorSatisfies(e -> assertThat(e).isInstanceOf(CriptaException.class)
                        .hasMessageContaining("Decryption failed").hasMessageNotContaining("Nota.texto").hasMessageNotContaining("333"))
                .verify();
    }
}
