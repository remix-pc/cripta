package io.github.remixpc.cripta.hibernate;

import io.github.remixpc.cripta.SearchKind;
import jakarta.persistence.Column;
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

    String apelido;

    @Encrypted
    String nome;

    @SearchIndex(of = "nome")
    @Column(length = 2048)
    String nomeSearch;

    @SearchIndex(of = "nome", kind = SearchKind.PREFIX)
    @Column(length = 2048)
    String nomePrefix;
}
