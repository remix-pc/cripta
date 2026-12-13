package io.github.remixpc.cripta.sample;

import io.github.remixpc.cripta.Masker;
import io.github.remixpc.cripta.hibernate.Encrypted;
import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.Id;
import org.hibernate.annotations.DynamicUpdate;

/**
 * {@code @DynamicUpdate} is recommended with {@code @Encrypted}: without it Hibernate rewrites every column on update,
 * so unchanged encrypted values get a new ciphertext (same plaintext, more writes).
 */
@Entity
@DynamicUpdate
public class Cliente {
    @Id
    @GeneratedValue
    private Long id;

    private String nome;

    @Encrypted
    @Column(length = 512)
    private String cpf;

    @Encrypted
    @Column(length = 512)
    private String telefone;

    @Encrypted
    private byte[] documento;

    protected Cliente() {
    }

    public Cliente(String nome, String cpf, String telefone) {
        this.nome = nome;
        this.cpf = cpf;
        this.telefone = telefone;
    }

    public Long getId() {
        return id;
    }

    public String getNome() {
        return nome;
    }

    public void setNome(String nome) {
        this.nome = nome;
    }

    public String getCpf() {
        return cpf;
    }

    public String getTelefone() {
        return telefone;
    }

    public byte[] getDocumento() {
        return documento;
    }

    public void setDocumento(byte[] documento) {
        this.documento = documento;
    }

    /** Safe for logs: sensitive fields are masked. */
    @Override
    public String toString() {
        return "Cliente[id=" + id + ", nome=" + nome + ", cpf=" + Masker.cpf(cpf)
                + ", telefone=" + Masker.phone(telefone) + "]";
    }
}
