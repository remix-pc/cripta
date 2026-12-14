package io.github.remixpc.cripta.r2dbc;

import io.github.remixpc.cripta.FieldCipher;
import io.github.remixpc.cripta.Keysets;
import io.github.remixpc.cripta.Purpose;
import io.github.remixpc.cripta.StaticKeyProvider;
import io.github.remixpc.cripta.jdbc.Encrypted;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.context.annotation.Bean;
import org.springframework.data.annotation.Id;
import org.springframework.data.r2dbc.repository.config.EnableR2dbcRepositories;
import org.springframework.data.relational.core.mapping.Table;
import org.springframework.data.repository.reactive.ReactiveCrudRepository;
import reactor.core.publisher.Flux;

/** A reactive app (R2DBC, no JDBC), used by the tests. */
@SpringBootApplication
@EnableR2dbcRepositories(considerNestedRepositories = true)
public class R2dbcApp {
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

        public Paciente(String nome, String cpf, byte[] exame) {
            this.nome = nome;
            this.cpf = cpf;
            this.exame = exame;
        }
    }

    @Table("nota")
    public record Nota(@Id Long id, String autor, @Encrypted String texto) {
    }

    public interface Pacientes extends ReactiveCrudRepository<Paciente, Long> {
        Flux<Paciente> findByNome(String nome);
    }

    public interface Notas extends ReactiveCrudRepository<Nota, Long> {
    }
}
