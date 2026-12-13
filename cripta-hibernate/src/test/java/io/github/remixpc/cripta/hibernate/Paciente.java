package io.github.remixpc.cripta.hibernate;

import io.github.remixpc.cripta.Normalize;
import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EntityListeners;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.Id;
import org.hibernate.annotations.DynamicUpdate;

import java.math.BigDecimal;
import java.time.LocalDate;

@Entity
@DynamicUpdate
@EntityListeners(BlindIndexListener.class)
public class Paciente {
    @Id
    @GeneratedValue
    Long id;

    String nome;

    @Encrypted
    @Column(length = 512)
    String cpf;

    @Encrypted(context = "prontuario-v1")
    @Column(length = 2048)
    String diagnostico;

    @Encrypted
    @Column(length = 4096)
    byte[] exame;

    @Encrypted
    String email;

    @BlindIndex(of = "email", normalize = Normalize.LOWER_TRIM)
    @Column(length = 64)
    String emailBidx;

    @Encrypted(mode = Encrypted.Mode.DETERMINISTIC)
    @Column(unique = true)
    String cartaoSus;

    @Encrypted
    LocalDate nascimento;

    @Encrypted
    BigDecimal renda;

    @Encrypted
    Integer filhos;
}
