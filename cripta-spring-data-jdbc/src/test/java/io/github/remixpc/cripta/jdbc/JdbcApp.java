package io.github.remixpc.cripta.jdbc;

import io.github.remixpc.cripta.FieldCipher;
import io.github.remixpc.cripta.Keysets;
import io.github.remixpc.cripta.Purpose;
import io.github.remixpc.cripta.StaticKeyProvider;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.context.annotation.Bean;
import org.springframework.data.annotation.Id;
import org.springframework.data.relational.core.mapping.Table;
import org.springframework.data.repository.CrudRepository;

import java.util.List;

/** A Spring Data JDBC app without JPA, used by the tests. */
@SpringBootApplication
@org.springframework.data.jdbc.repository.config.EnableJdbcRepositories(considerNestedRepositories = true)
public class JdbcApp {
    static final StaticKeyProvider KEYS;

    static {
        StaticKeyProvider.Builder b = StaticKeyProvider.builder();
        for (Purpose p : Purpose.values()) {
            b.keyset(p, Keysets.generate(p));
        }
        KEYS = b.build();
    }

    @Bean
    FieldCipher fieldCipher() {
        return new FieldCipher(KEYS);
    }

    @Table("paciente")
    public static class Paciente {
        @Id
        Long id;
        String nome;
        @Encrypted
        String cpf;
        @Encrypted
        byte[] exame;
        @org.springframework.data.relational.core.mapping.Embedded.Nullable(prefix = "end_")
        Endereco endereco;
        List<Contato> contatos = new java.util.ArrayList<>();

        public Paciente(String nome, String cpf, byte[] exame) {
            this.nome = nome;
            this.cpf = cpf;
            this.exame = exame;
        }
    }

    public static class Endereco {
        String cidade;
        @Encrypted
        String rua;

        public Endereco(String cidade, String rua) {
            this.cidade = cidade;
            this.rua = rua;
        }
    }

    @Table("contato")
    public record Contato(String tipo, @Encrypted String valor) {
    }

    @Table("nota")
    public record Nota(@Id Long id, String autor, @Encrypted String texto) {
    }

    public interface Pacientes extends CrudRepository<Paciente, Long> {
        List<Paciente> findByNome(String nome);
    }

    public interface Notas extends CrudRepository<Nota, Long> {
    }
}
