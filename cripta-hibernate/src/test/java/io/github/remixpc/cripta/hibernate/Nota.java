package io.github.remixpc.cripta.hibernate;

import jakarta.persistence.Entity;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.Id;

@Entity
public class Nota {
    @Id
    @GeneratedValue
    Long id;

    @Encrypted
    String texto;
}
