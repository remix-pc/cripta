package io.github.remixpc.cripta.sample;

import com.fasterxml.jackson.annotation.JsonCreator;
import com.fasterxml.jackson.annotation.JsonProperty;
import io.github.remixpc.cripta.JsonEncrypted;
import java.time.LocalDate;

/** Endpoint-only field encryption example. Send only SealedMessage bytes across an E2EE boundary. */
public final class ClienteMessage {
    private final transient Long id;
    private final transient String nome;
    private final transient String cpf;
    private final transient LocalDate nascimento;

    @JsonCreator
    public ClienteMessage(@JsonProperty("id") @JsonEncrypted Long id,
                          @JsonProperty("nome") @JsonEncrypted String nome,
                          @JsonProperty("cpf") @JsonEncrypted String cpf,
                          @JsonProperty("nascimento") @JsonEncrypted LocalDate nascimento) {
        this.id = id;
        this.nome = nome;
        this.cpf = cpf;
        this.nascimento = nascimento;
    }

    @JsonProperty("id") @JsonEncrypted
    public Long id() { return id; }

    @JsonProperty("nome") @JsonEncrypted
    public String nome() { return nome; }

    @JsonProperty("cpf") @JsonEncrypted
    public String cpf() { return cpf; }

    @JsonProperty("nascimento") @JsonEncrypted
    public LocalDate nascimento() { return nascimento; }

    @Override
    public String toString() { return "ClienteMessage[REDACTED]"; }
}
