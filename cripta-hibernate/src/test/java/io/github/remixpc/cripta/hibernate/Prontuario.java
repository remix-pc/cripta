package io.github.remixpc.cripta.hibernate;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EntityListeners;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import org.hibernate.annotations.DynamicUpdate;

import java.time.LocalDate;

@Entity
@DynamicUpdate
@EntityListeners(CriptaListener.class)
public class Prontuario {
    @Id
    @GeneratedValue(strategy = GenerationType.SEQUENCE)
    Long id;

    String nome;

    @Encrypted
    String diagnostico;

    @Encrypted
    byte[] exame;

    @Encrypted
    LocalDate data;

    @RowTag
    @Column(length = 43)
    String rowTag;
}
