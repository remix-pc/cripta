package io.github.remixpc.cripta.jackson2;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.exc.InvalidFormatException;
import com.fasterxml.jackson.datatype.jsr310.JavaTimeModule;
import io.github.remixpc.cripta.FieldCipher;
import io.github.remixpc.cripta.JsonEncrypted;
import io.github.remixpc.cripta.Keysets;
import io.github.remixpc.cripta.Purpose;
import io.github.remixpc.cripta.StaticKeyProvider;
import io.github.remixpc.cripta.jackson.CriptaJacksonModule;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.json.JsonMapper;

import java.math.BigDecimal;
import java.time.LocalDate;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class CriptaJackson2ModuleTest {
    record Endereco(String rua, String cep) {
    }

    record Pedido(Long id, @JsonEncrypted String cpf, @JsonEncrypted Endereco endereco,
                  @JsonEncrypted LocalDate nascimento, @JsonEncrypted BigDecimal renda,
                  @JsonEncrypted List<String> telefones, String loja) {
    }

    final FieldCipher cipher = new FieldCipher(StaticKeyProvider.builder()
            .keyset(Purpose.AEAD, Keysets.generate(Purpose.AEAD)).build());
    final ObjectMapper jackson2 = new ObjectMapper().registerModule(new JavaTimeModule())
            .registerModule(new CriptaJackson2Module(cipher));
    final JsonMapper jackson3 = JsonMapper.builder().addModule(new CriptaJacksonModule(cipher)).build();
    final Pedido pedido = new Pedido(7L, "123.456.789-09", new Endereco("Rua A", "01000-000"),
            LocalDate.of(1990, 5, 17), new BigDecimal("4500.50"), List.of("11 9999-0000"), "SP-01");

    @Test
    void roundTripsEveryType() throws Exception {
        String json = jackson2.writeValueAsString(pedido);

        assertThat(json).contains("\"loja\":\"SP-01\"").doesNotContain("123.456", "Rua A", "1990", "4500", "9999");
        assertThat(jackson2.readValue(json, Pedido.class)).isEqualTo(pedido);
    }

    @Test
    void messagesMoveBetweenJackson2AndJackson3() throws Exception {
        assertThat(jackson3.readValue(jackson2.writeValueAsString(pedido), Pedido.class)).isEqualTo(pedido);
        assertThat(jackson2.readValue(jackson3.writeValueAsString(pedido), Pedido.class)).isEqualTo(pedido);
    }

    /** Audit finding A12: JSON contexts start with "json:", so database column values are not accepted. */
    @Test
    void databaseColumnValuesAreRejectedUnlessLegacyContextsAreAccepted() throws Exception {
        String fromDatabase = "{\"id\":1,\"cpf\":\"" + cipher.encrypt("123.456.789-09", "Pedido.cpf") + "\"}";
        ObjectMapper legacy = new ObjectMapper().registerModule(new JavaTimeModule())
                .registerModule(new CriptaJackson2Module(cipher, true));

        assertThatThrownBy(() -> jackson2.readValue(fromDatabase, Pedido.class)).isInstanceOf(InvalidFormatException.class);
        assertThat(legacy.readValue(fromDatabase, Pedido.class).cpf()).isEqualTo("123.456.789-09");
        String json = jackson2.writeValueAsString(pedido);
        String cpf = json.substring(json.indexOf("\"cpf\":\"") + 7);
        assertThat(cipher.decrypt(cpf.substring(0, cpf.indexOf('"')), "json:Pedido.cpf")).isEqualTo("123.456.789-09");
    }

    @Test
    void plaintextIsRejected() {
        assertThatThrownBy(() -> jackson2.readValue("{\"id\":1,\"cpf\":\"123\"}", Pedido.class))
                .isInstanceOf(InvalidFormatException.class).hasMessageContaining("must be a cripta-encrypted string");
    }

    record Guarded(@JsonEncrypted(context = "guarded-v1") String value) {}
    record Alias(@ProtectedJson String value) {}

    @Test
    void missingModuleFailsClosed() throws Exception {
        var bare = new ObjectMapper();
        assertThatThrownBy(() -> bare.writeValueAsString(new Alias("SECRET_CANARY"))).hasMessageNotContaining("SECRET_CANARY");
        var dto = new Guarded("SECRET_CANARY");
        assertThatThrownBy(() -> bare.writeValueAsString(dto)).hasMessageNotContaining("SECRET_CANARY");
        assertThatThrownBy(() -> bare.readValue("{\"value\":\"SECRET_CANARY\"}", Guarded.class))
                .hasMessageNotContaining("SECRET_CANARY");
        var body = jackson2.writeValueAsString(dto);
        assertThat(body).doesNotContain("SECRET_CANARY");
        assertThat(jackson2.readValue(body, Guarded.class)).isEqualTo(dto);
    }

    record OldEvent(@JsonEncrypted(context = "date") StringBuilder date) {}
    record NewEvent(@JsonEncrypted(context = "date") LocalDate date) {}

    @Test
    void incompatibleSchemaDoesNotExposeDecryptedInput() throws Exception {
        String body = jackson2.writeValueAsString(new OldEvent(new StringBuilder("SECRET_CANARY")));
        assertThatThrownBy(() -> jackson2.readValue(body, NewEvent.class))
                .hasMessageContaining("CRIPTA-1004").hasMessageNotContaining("SECRET_CANARY").hasNoCause();
    }
}
