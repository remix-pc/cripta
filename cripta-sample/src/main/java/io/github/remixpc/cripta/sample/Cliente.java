package io.github.remixpc.cripta.sample;

import io.github.remixpc.cripta.Masker;
import io.github.remixpc.cripta.Normalize;
import io.github.remixpc.cripta.hibernate.BlindIndex;
import io.github.remixpc.cripta.hibernate.CriptaListener;
import io.github.remixpc.cripta.hibernate.SearchIndex;
import io.github.remixpc.cripta.hibernate.Encrypted;
import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EntityListeners;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.Id;
import org.hibernate.annotations.DynamicUpdate;

import java.time.LocalDate;

/**
 * {@code @DynamicUpdate} is recommended with {@code @Encrypted}: without it Hibernate rewrites every column on update,
 * so unchanged encrypted values get a new ciphertext (same plaintext, more writes).
 */
@Entity
@DynamicUpdate
@EntityListeners(CriptaListener.class)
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

    /** Randomized, found through the blind index below (case-insensitive). */
    @Encrypted
    @Column(length = 512)
    private String email;

    @BlindIndex(of = "email", normalize = Normalize.LOWER_TRIM)
    @Column(length = 32)
    private String emailBidx;

    /** Deterministic: exact-match queries and a unique constraint work directly. */
    @Encrypted(mode = Encrypted.Mode.DETERMINISTIC)
    @Column(length = 512, unique = true)
    private String cartaoSus;

    @Encrypted
    private LocalDate nascimento;

    @Encrypted
    @Column(length = 1024)
    private String endereco;

    /** Lets findByEnderecoContaining("flores recife") search the encrypted address by word prefix. */
    @SearchIndex(of = "endereco")
    @Column(length = 2048)
    private String enderecoSearch;

    /** Argon2id hash, never encrypted. */
    private String senhaHash;

    protected Cliente() {
    }

    public Cliente(String nome, String cpf, String telefone) {
        this.nome = nome;
        this.cpf = cpf;
        this.telefone = telefone;
    }

    public Long getId() { return id; }
    public String getNome() { return nome; }
    public void setNome(String nome) { this.nome = nome; }
    public String getCpf() { return cpf; }
    public String getTelefone() { return telefone; }
    public byte[] getDocumento() { return documento; }
    public void setDocumento(byte[] documento) { this.documento = documento; }
    public String getEmail() { return email; }
    public void setEmail(String email) { this.email = email; }
    public String getCartaoSus() { return cartaoSus; }
    public void setCartaoSus(String cartaoSus) { this.cartaoSus = cartaoSus; }
    public LocalDate getNascimento() { return nascimento; }
    public void setNascimento(LocalDate nascimento) { this.nascimento = nascimento; }
    public String getEndereco() { return endereco; }
    public void setEndereco(String endereco) { this.endereco = endereco; }
    public String getSenhaHash() { return senhaHash; }
    public void setSenhaHash(String senhaHash) { this.senhaHash = senhaHash; }

    /** Safe for logs: sensitive fields are masked. */
    @Override
    public String toString() {
        return "Cliente[id=" + id + ", nome=" + nome + ", cpf=" + Masker.cpf(cpf)
                + ", telefone=" + Masker.phone(telefone) + ", email=" + Masker.email(email) + "]";
    }
}
