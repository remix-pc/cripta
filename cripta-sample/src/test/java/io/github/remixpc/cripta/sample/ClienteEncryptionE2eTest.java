package io.github.remixpc.cripta.sample;

import io.github.remixpc.cripta.Keysets;
import io.github.remixpc.cripta.MasterKey;
import io.github.remixpc.cripta.Purpose;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.health.contributor.HealthIndicator;
import org.springframework.boot.health.contributor.Status;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.testcontainers.service.connection.ServiceConnection;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import org.testcontainers.postgresql.PostgreSQLContainer;

import static org.assertj.core.api.Assertions.assertThat;

@SpringBootTest
@Testcontainers
class ClienteEncryptionE2eTest {

    @Container
    @ServiceConnection
    static PostgreSQLContainer postgres = new PostgreSQLContainer("postgres:17-alpine");

    static final String MASTER = MasterKey.generateBase64();

    @DynamicPropertySource
    static void keys(DynamicPropertyRegistry registry) {
        registry.add("cripta.master-key", () -> MASTER);
        registry.add("cripta.keysets.aead", () -> Keysets.toEncryptedJson(
                Keysets.generate(Purpose.AEAD), MasterKey.fromBase64(MASTER), Purpose.AEAD));
    }

    @Autowired
    ClienteRepository repository;

    @Autowired
    JdbcTemplate jdbc;

    @Autowired
    HealthIndicator criptaHealthIndicator;

    @Autowired
    io.github.remixpc.cripta.FieldCipher cipher;

    /** Regression: a shared type instance used to encrypt every column with the last column's context. */
    @Test
    void eachColumnHasItsOwnContext() {
        Long id = repository.save(new Cliente("Ana", "123.456.789-09", "(11) 91234-5678")).getId();
        String cpf = jdbc.queryForObject("select cpf from cliente where id = ?", String.class, id);
        String telefone = jdbc.queryForObject("select telefone from cliente where id = ?", String.class, id);

        assertThat(cipher.decrypt(cpf, "Cliente.cpf")).isEqualTo("123.456.789-09");
        assertThat(cipher.decrypt(telefone, "Cliente.telefone")).isEqualTo("(11) 91234-5678");
    }

    @Test
    void databaseOnlySeesCiphertext() {
        Cliente cliente = new Cliente("Maria", "123.456.789-09", "(11) 98765-4321");
        cliente.setDocumento("RG 12.345.678-9".getBytes());
        Long id = repository.save(cliente).getId();

        String cpf = jdbc.queryForObject("select cpf from cliente where id = ?", String.class, id);
        String telefone = jdbc.queryForObject("select telefone from cliente where id = ?", String.class, id);
        byte[] documento = jdbc.queryForObject("select documento from cliente where id = ?", byte[].class, id);

        assertThat(cpf).startsWith("cripta1:").doesNotContain("123.456");
        assertThat(telefone).startsWith("cripta1:").doesNotContain("98765");
        assertThat(new String(documento)).doesNotContain("12.345");

        Cliente loaded = repository.findById(id).orElseThrow();
        assertThat(loaded.getCpf()).isEqualTo("123.456.789-09");
        assertThat(loaded.getTelefone()).isEqualTo("(11) 98765-4321");
        assertThat(new String(loaded.getDocumento())).isEqualTo("RG 12.345.678-9");
        assertThat(loaded.toString()).contains("***.***.***-09").doesNotContain("123.456");
    }

    @Test
    void updatingNameKeepsEncryptedColumnsUntouched() {
        Long id = repository.save(new Cliente("João", "111.222.333-44", null)).getId();
        String before = jdbc.queryForObject("select cpf from cliente where id = ?", String.class, id);

        Cliente cliente = repository.findById(id).orElseThrow();
        cliente.setNome("João Silva");
        repository.save(cliente);

        assertThat(jdbc.queryForObject("select cpf from cliente where id = ?", String.class, id)).isEqualTo(before);
        assertThat(jdbc.queryForObject("select telefone from cliente where id = ?", String.class, id)).isNull();
    }

    @Test
    void healthIsUp() {
        assertThat(criptaHealthIndicator.health().getStatus()).isEqualTo(Status.UP);
    }
}
