package io.github.remixpc.cripta.spring.data.bad;

import io.github.remixpc.cripta.Normalize;
import io.github.remixpc.cripta.hibernate.BlindIndex;
import io.github.remixpc.cripta.hibernate.CriptaListener;
import io.github.remixpc.cripta.hibernate.Encrypted;
import jakarta.persistence.Entity;
import jakarta.persistence.EntityListeners;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.Id;

@Entity
@EntityListeners(CriptaListener.class)
public class Contato {
    @Id
    @GeneratedValue
    Long id;

    @Encrypted
    String email;

    @BlindIndex(of = "email", normalize = Normalize.LOWER_TRIM)
    String emailBidx;
}
