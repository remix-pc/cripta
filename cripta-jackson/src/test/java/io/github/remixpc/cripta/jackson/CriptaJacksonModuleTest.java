package io.github.remixpc.cripta.jackson;

import io.github.remixpc.cripta.FieldCipher;
import io.github.remixpc.cripta.JsonEncrypted;
import io.github.remixpc.cripta.Keysets;
import io.github.remixpc.cripta.Purpose;
import io.github.remixpc.cripta.StaticKeyProvider;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.exc.InvalidFormatException;
import tools.jackson.databind.json.JsonMapper;

import java.math.BigDecimal;
import java.time.LocalDate;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class CriptaJacksonModuleTest {
    record Endereco(String rua, String cep) {
    }

    record Pedido(Long id, @JsonEncrypted String cpf, @JsonEncrypted Endereco endereco,
                  @JsonEncrypted LocalDate nascimento, @JsonEncrypted BigDecimal renda,
                  @JsonEncrypted List<String> telefones, @JsonEncrypted(context = "pedido-obs-v1") String obs,
                  String loja) {
    }

    static class Legado {
        private String cpf;

        @JsonEncrypted
        public String getCpf() { return cpf; }
        public void setCpf(String cpf) { this.cpf = cpf; }
    }

    final FieldCipher cipher = new FieldCipher(StaticKeyProvider.builder()
            .keyset(Purpose.AEAD, Keysets.generate(Purpose.AEAD)).build());
    final JsonMapper mapper = JsonMapper.builder().addModule(new CriptaJacksonModule(cipher)).build();

    final Pedido pedido = new Pedido(7L, "123.456.789-09", new Endereco("Rua A, 10", "01000-000"),
            LocalDate.of(1990, 5, 17), new BigDecimal("4500.50"), List.of("11 9999-0000"), "frágil", "SP-01");

    @Test
    void writesCiphertextAndReadsBackEveryType() {
        String json = mapper.writeValueAsString(pedido);

        assertThat(json).contains("\"id\":7", "\"loja\":\"SP-01\"")
                .doesNotContain("123.456", "Rua A", "1990", "4500", "9999", "frágil");
        JsonNode tree = mapper.readTree(json);
        assertThat(tree.get("cpf").asString()).startsWith("cripta1:");
        assertThat(tree.get("endereco").isString()).isTrue();

        assertThat(mapper.readValue(json, Pedido.class)).isEqualTo(pedido);
    }

    @Test
    void stringsUseTheSameFormatAsDatabaseColumnsUnderAJsonContext() {
        JsonNode tree = mapper.readTree(mapper.writeValueAsString(pedido));

        assertThat(cipher.decrypt(tree.get("cpf").asString(), "json:Pedido.cpf")).isEqualTo("123.456.789-09");
        assertThat(cipher.decrypt(tree.get("obs").asString(), "json:pedido-obs-v1")).isEqualTo("frágil");
    }

    @Test
    void valueMovedToAnotherFieldIsRejected() {
        JsonNode tree = mapper.readTree(mapper.writeValueAsString(pedido));
        String forged = mapper.writeValueAsString(mapper.createObjectNode()
                .put("id", 7).put("cpf", tree.get("obs").asString()).put("loja", "x"));

        assertThatThrownBy(() -> mapper.readValue(forged, Pedido.class)).isInstanceOf(InvalidFormatException.class);
    }

    @Test
    void plaintextIsRejectedWithoutEchoingIt() {
        String json = "{\"id\":1,\"cpf\":\"123.456.789-09\"}";

        assertThatThrownBy(() -> mapper.readValue(json, Pedido.class))
                .isInstanceOf(InvalidFormatException.class)
                .hasMessageContaining("must be a cripta-encrypted string");
    }

    @Test
    void nullsStayNullAndGettersWork() {
        Pedido vazio = new Pedido(1L, null, null, null, null, null, null, null);
        assertThat(mapper.readValue(mapper.writeValueAsString(vazio), Pedido.class)).isEqualTo(vazio);

        Legado legado = new Legado();
        legado.setCpf("111");
        String json = mapper.writeValueAsString(legado);
        assertThat(json).doesNotContain("111");
        assertThat(mapper.readValue(json, Legado.class).getCpf()).isEqualTo("111");
    }

    record Guarded(@JsonEncrypted(context = "guarded-v1") String value) {}
    record Alias(@ProtectedJson String value) {}

    @Test
    void missingModuleFailsClosed() throws Exception {
        var bare = JsonMapper.builder().build();
        assertThatThrownBy(() -> bare.writeValueAsString(new Alias("SECRET_CANARY"))).hasMessageNotContaining("SECRET_CANARY");
        var dto = new Guarded("SECRET_CANARY");
        assertThatThrownBy(() -> bare.writeValueAsString(dto)).hasMessageNotContaining("SECRET_CANARY");
        assertThatThrownBy(() -> bare.readValue("{\"value\":\"SECRET_CANARY\"}", Guarded.class))
                .hasMessageNotContaining("SECRET_CANARY");
        var body = mapper.writeValueAsString(dto);
        assertThat(body).doesNotContain("SECRET_CANARY");
        assertThat(mapper.readValue(body, Guarded.class)).isEqualTo(dto);
    }

    record OldEvent(@JsonEncrypted(context = "date") StringBuilder date) {}
    record NewEvent(@JsonEncrypted(context = "date") LocalDate date) {}

    @Test
    void incompatibleSchemaDoesNotExposeDecryptedInput() throws Exception {
        String body = mapper.writeValueAsString(new OldEvent(new StringBuilder("SECRET_CANARY")));
        assertThatThrownBy(() -> mapper.readValue(body, NewEvent.class))
                .hasMessageContaining("CRIPTA-1004").hasMessageNotContaining("SECRET_CANARY").hasNoCause();
    }
}
