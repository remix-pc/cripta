package io.github.remixpc.cripta.sample;

import io.github.remixpc.cripta.jackson.JsonEncrypted;

import java.time.LocalDate;

/** Event published to other services: sensitive fields travel encrypted in the JSON. */
public record ClienteMessage(Long id, String nome, @JsonEncrypted String cpf, @JsonEncrypted LocalDate nascimento) {
}
