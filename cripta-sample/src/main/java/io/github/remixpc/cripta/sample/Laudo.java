package io.github.remixpc.cripta.sample;

import io.github.remixpc.cripta.hibernate.CriptaListener;
import io.github.remixpc.cripta.hibernate.Encrypted;
import io.github.remixpc.cripta.hibernate.RowTag;
import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EntityListeners;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import org.hibernate.annotations.DynamicUpdate;

/** A medical report bound to its row: copying the result of one report into another is detected on load. */
@Entity
@DynamicUpdate
@EntityListeners(CriptaListener.class)
public class Laudo {
    @Id
    @GeneratedValue(strategy = GenerationType.SEQUENCE)
    private Long id;

    private Long pacienteId;

    @Encrypted
    @Column(length = 1024)
    private String resultado;

    @RowTag
    @Column(length = 43)
    private String rowTag;

    protected Laudo() {
    }

    public Laudo(Long pacienteId, String resultado) {
        this.pacienteId = pacienteId;
        this.resultado = resultado;
    }

    public Long getId() { return id; }
    public String getResultado() { return resultado; }
    public void setResultado(String resultado) { this.resultado = resultado; }
}
