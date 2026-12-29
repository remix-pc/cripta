package io.github.remixpc.cripta.jdbc;

import io.github.remixpc.cripta.CriptaException;
import io.github.remixpc.cripta.FieldCipher;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.testcontainers.service.connection.ServiceConnection;
import org.springframework.jdbc.core.JdbcTemplate;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import org.testcontainers.postgresql.PostgreSQLContainer;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

@SpringBootTest(properties = "spring.sql.init.mode=always")
@Testcontainers
class SpringDataJdbcE2eTest {
    @Container
    @ServiceConnection
    static PostgreSQLContainer postgres = new PostgreSQLContainer("postgres:17-alpine");

    @Autowired JdbcApp.Pacientes pacientes;
    @Autowired JdbcApp.Notas notas;
    @Autowired JdbcTemplate jdbc;
    @Autowired FieldCipher cipher;

    @Test
    void storesCiphertextAndLeavesTheAppObjectInPlaintext() {
        JdbcApp.Paciente p = new JdbcApp.Paciente("Maria", "123.456.789-09", new byte[]{1, 2, 3});
        JdbcApp.Paciente saved = pacientes.save(p);

        assertThat(saved).isSameAs(p);
        assertThat(p.id).isNotNull();
        assertThat(p.cpf).isEqualTo("123.456.789-09");
        String raw = jdbc.queryForObject("select cpf from paciente where id = ?", String.class, p.id);
        assertThat(raw).startsWith("cripta1:").doesNotContain("123.456");
        assertThat(cipher.decrypt(raw, "Paciente.cpf")).isEqualTo("123.456.789-09"); // same format as JPA

        JdbcApp.Paciente loaded = pacientes.findById(p.id).orElseThrow();
        assertThat(loaded.cpf).isEqualTo("123.456.789-09");
        assertThat(loaded.exame).containsExactly(1, 2, 3);
        assertThat(pacientes.findByNome("Maria")).extracting(x -> x.cpf).contains("123.456.789-09");
    }

    @Test
    void updatesReencryptAndRecordsWork() {
        JdbcApp.Paciente p = pacientes.save(new JdbcApp.Paciente("João", "111", null));
        p.cpf = "222";
        pacientes.save(p);
        assertThat(pacientes.findById(p.id).orElseThrow().cpf).isEqualTo("222");

        JdbcApp.Nota nota = notas.save(new JdbcApp.Nota(null, "ana", "texto secreto"));
        assertThat(nota.texto()).isEqualTo("texto secreto");
        assertThat(nota.id()).isNotNull();
        assertThat(jdbc.queryForObject("select texto from nota where id = ?", String.class, nota.id()))
                .startsWith("cripta1:");
        assertThat(notas.findById(nota.id()).orElseThrow().texto()).isEqualTo("texto secreto");
    }

    @Test
    void embeddedObjectsAndChildEntitiesAreEncryptedToo() {
        JdbcApp.Paciente p = new JdbcApp.Paciente("Lia", "555", null);
        p.endereco = new JdbcApp.Endereco("Recife", "Rua das Flores, 10");
        p.contatos.add(new JdbcApp.Contato("email", "lia@x.com"));
        p.contatos.add(new JdbcApp.Contato("fone", "81 99999-0000"));
        pacientes.save(p);

        assertThat(p.endereco.rua).isEqualTo("Rua das Flores, 10");
        assertThat(p.contatos).extracting(JdbcApp.Contato::valor).containsExactly("lia@x.com", "81 99999-0000");
        assertThat(jdbc.queryForObject("select end_rua from paciente where id = ?", String.class, p.id))
                .startsWith("cripta1:");
        assertThat(jdbc.queryForObject("select end_cidade from paciente where id = ?", String.class, p.id))
                .isEqualTo("Recife");
        assertThat(jdbc.queryForList("select valor from contato where paciente = ? order by paciente_key",
                String.class, p.id)).allMatch(v -> v.startsWith("cripta1:"));
        assertThat(cipher.decrypt(jdbc.queryForObject("select valor from contato where paciente = ? and paciente_key = 0",
                String.class, p.id), "Contato.valor")).isEqualTo("lia@x.com");

        JdbcApp.Paciente loaded = pacientes.findById(p.id).orElseThrow();
        assertThat(loaded.endereco.rua).isEqualTo("Rua das Flores, 10");
        assertThat(loaded.contatos).extracting(JdbcApp.Contato::valor).containsExactly("lia@x.com", "81 99999-0000");
    }

    @Test
    void valuesMovedFromAnotherColumnFailToLoad() {
        JdbcApp.Paciente p = pacientes.save(new JdbcApp.Paciente("Rui", "333", null));
        JdbcApp.Nota nota = notas.save(new JdbcApp.Nota(null, "b", "y"));
        jdbc.update("update nota set texto = (select cpf from paciente where id = ?) where id = ?", p.id, nota.id());

        assertThatThrownBy(() -> notas.findById(nota.id())).isInstanceOf(CriptaException.class)
                .hasMessageContaining("Decryption failed").hasMessageNotContaining("Nota.texto").hasMessageNotContaining("333");
    }
}
