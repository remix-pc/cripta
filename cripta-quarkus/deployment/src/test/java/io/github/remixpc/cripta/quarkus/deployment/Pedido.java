package io.github.remixpc.cripta.quarkus.deployment;

import io.github.remixpc.cripta.Normalize;
import io.github.remixpc.cripta.hibernate.BlindIndex;
import io.github.remixpc.cripta.hibernate.CriptaListener;
import io.github.remixpc.cripta.hibernate.Encrypted;
import io.github.remixpc.cripta.hibernate.TenantColumn;
import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EntityListeners;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.Id;

@Entity
@EntityListeners(CriptaListener.class)
public class Pedido {
    @Id
    @GeneratedValue
    public Long id;

    @TenantColumn
    public String loja;

    @Encrypted
    @Column(length = 1024)
    public String nota;

    @Encrypted
    @Column(length = 1024)
    public String email;

    @BlindIndex(of = "email", normalize = Normalize.LOWER_TRIM)
    @Column(length = 64)
    public String emailBidx;
}
