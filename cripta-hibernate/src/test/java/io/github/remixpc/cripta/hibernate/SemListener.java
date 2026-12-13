package io.github.remixpc.cripta.hibernate;

import jakarta.persistence.Entity;
import jakarta.persistence.Id;

/** Missing @EntityListeners(BlindIndexListener.class): startup must fail. */
@Entity
public class SemListener {
    @Id
    Long id;

    String email;

    @BlindIndex(of = "email")
    String emailBidx;
}
