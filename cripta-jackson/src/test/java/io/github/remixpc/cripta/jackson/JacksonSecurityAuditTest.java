package io.github.remixpc.cripta.jackson;

import io.github.remixpc.cripta.FieldCipher;
import io.github.remixpc.cripta.JsonEncrypted;
import io.github.remixpc.cripta.Keysets;
import io.github.remixpc.cripta.Purpose;
import io.github.remixpc.cripta.StaticKeyProvider;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.exc.InvalidFormatException;
import tools.jackson.databind.json.JsonMapper;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * Security audit, December 2026 (see docs/security-audit-2026-12.md), finding A12 (fixed): JSON values used the same
 * context as {@code @Encrypted} columns ({@code SimpleClassName.property}), so a DTO named like an entity accepted
 * that entity's column values, e.g. from a database dump. JSON contexts now start with {@code json:}. Values written
 * before can still be read with {@code acceptLegacyContext}, for migration only.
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
    final JsonMapper legacy = JsonMapper.builder().addModule(new CriptaJacksonModule(cipher, true)).build();

    @Test
    void a12_databaseColumnValueIsRejectedByADtoWithTheSameSimpleName() {
        String fromDatabaseDump = cipher.encrypt("123.456.789-09", "Cliente.cpf"); // @Encrypted Cliente.cpf

        assertThatThrownBy(() -> mapper.readValue("{\"cpf\":\"" + fromDatabaseDump + "\"}", Api.Cliente.class))
                .isInstanceOf(InvalidFormatException.class);
    }

    @Test
    void a12_jsonValuesUseTheirOwnContext() {
        String json = mapper.writeValueAsString(new Api.Cliente("123.456.789-09"));
        String value = json.substring(json.indexOf("cripta1:"), json.lastIndexOf('"'));

        assertThat(cipher.decrypt(value, "json:Cliente.cpf")).isEqualTo("123.456.789-09");
    }

    @Test
    void a12_legacyValuesAreReadOnlyWhenAllowed() {
        String writtenBefore = "{\"cpf\":\"" + cipher.encrypt("123.456.789-09", "Cliente.cpf") + "\"}";

        assertThat(legacy.readValue(writtenBefore, Api.Cliente.class).cpf()).isEqualTo("123.456.789-09");
        assertThat(legacy.readValue(mapper.writeValueAsString(new Api.Cliente("x")), Api.Cliente.class).cpf())
                .isEqualTo("x");
    }

    /** Still open, by design: contexts ignore the package, so classes can move without breaking stored values. */
    @Test
    void a12_dtosInDifferentPackagesStillShareTheContext() {
        String json = mapper.writeValueAsString(new Mensageria.Cliente("123.456.789-09"));

        assertThat(mapper.readValue(json, Api.Cliente.class).cpf()).isEqualTo("123.456.789-09");
    }
}
