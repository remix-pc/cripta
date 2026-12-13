package io.github.remixpc.cripta.hibernate;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.Id;

@Entity
@org.hibernate.annotations.DynamicUpdate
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
}
