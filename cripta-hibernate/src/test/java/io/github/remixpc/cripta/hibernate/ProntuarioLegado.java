package io.github.remixpc.cripta.hibernate;

import jakarta.persistence.Entity;
import jakarta.persistence.EntityListeners;
import jakarta.persistence.Id;

/** Adopting row tags on existing data: assigned id, tags allowed to be missing. */
@Entity
@EntityListeners(CriptaListener.class)
public class ProntuarioLegado {
    @Id
    Long id;

    @Encrypted
    String diagnostico;

    @RowTag(allowMissing = true)
    String rowTag;
}
