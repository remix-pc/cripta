package io.github.remixpc.cripta.jackson;

import io.github.remixpc.cripta.FieldCipher;
import io.github.remixpc.cripta.JsonEncrypted;
import io.github.remixpc.cripta.Keysets;
import io.github.remixpc.cripta.Purpose;
import io.github.remixpc.cripta.StaticKeyProvider;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.json.JsonMapper;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Security audit, December 2026 (see docs/security-audit-2026-12.md), finding A12: the default context is
 * {@code SimpleClassName.property}, the same scheme as {@code @Encrypted} columns ({@code Entity.field}) and blind to
 * packages. A DTO named like an entity accepts that entity's column values, and two DTOs with the same simple name
 * accept each other's values.
 */
class JacksonSecurityAuditTest {
    static final class Api {
        record Cliente(@JsonEncrypted String cpf) {
        }
    }

    static final class Mensageria {
        record Cliente(@JsonEncrypted String cpf) {
        }
    }

    final FieldCipher cipher = new FieldCipher(StaticKeyProvider.builder()
            .keyset(Purpose.AEAD, Keysets.generate(Purpose.AEAD)).build());
    final JsonMapper mapper = JsonMapper.builder().addModule(new CriptaJacksonModule(cipher)).build();

    @Test
    void a12_databaseColumnValueIsAcceptedByADtoWithTheSameSimpleName() {
        String fromDatabaseDump = cipher.encrypt("123.456.789-09", "Cliente.cpf"); // @Encrypted Cliente.cpf

        Api.Cliente read = mapper.readValue("{\"cpf\":\"" + fromDatabaseDump + "\"}", Api.Cliente.class);

        assertThat(read.cpf()).isEqualTo("123.456.789-09");
    }

    @Test
    void a12_dtosInDifferentPackagesShareTheContext() {
        String json = mapper.writeValueAsString(new Mensageria.Cliente("123.456.789-09"));

        assertThat(mapper.readValue(json, Api.Cliente.class).cpf()).isEqualTo("123.456.789-09");
    }
}
