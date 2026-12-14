package io.github.remixpc.cripta.hibernate;

import jakarta.persistence.Entity;
import jakarta.persistence.Id;

@Entity
public class RowTagSemListener {
    @Id
    Long id;

    @Encrypted
    String segredo;

    @RowTag
    String rowTag;
}
