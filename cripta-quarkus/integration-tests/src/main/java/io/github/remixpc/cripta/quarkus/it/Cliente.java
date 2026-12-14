package io.github.remixpc.cripta.quarkus.it;

import io.github.remixpc.cripta.Normalize;
import io.github.remixpc.cripta.hibernate.BlindIndex;
import io.github.remixpc.cripta.hibernate.CriptaListener;
import io.github.remixpc.cripta.hibernate.Encrypted;
import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EntityListeners;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.Id;

import java.time.LocalDate;

@Entity
@EntityListeners(CriptaListener.class)
public class Cliente {
    @Id
    @GeneratedValue
    public Long id;

    @Encrypted
    @Column(length = 1024)
    public String cpf;

    @Encrypted
    @Column(length = 1024)
    public String email;

    @BlindIndex(of = "email", normalize = Normalize.LOWER_TRIM)
    @Column(length = 64)
    public String emailBidx;

    @Encrypted(mode = Encrypted.Mode.DETERMINISTIC)
    @Column(length = 1024)
    public String cartao;

    @Encrypted
    @Column(length = 1024)
    public LocalDate nascimento;
}
