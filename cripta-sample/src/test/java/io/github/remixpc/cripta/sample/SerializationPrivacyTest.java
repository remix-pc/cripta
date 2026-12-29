package io.github.remixpc.cripta.sample;

import com.google.gson.Gson;
import io.github.remixpc.cripta.*;
import io.github.remixpc.cripta.jackson.CriptaJacksonModule;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.MapperFeature;
import tools.jackson.databind.json.JsonMapper;
import java.time.LocalDate;

import static org.junit.jupiter.api.Assertions.*;

class SerializationPrivacyTest {
    @Test
    void onlySealedBytesCrossAnAnnotationBlindTransport() throws Exception {
        record LocalOnly(@JsonEncrypted String value) {}
        String marker = "DTO_PRIVATE_X97";
        var bare = JsonMapper.builder().disable(MapperFeature.USE_ANNOTATIONS).build();
        var local = new LocalOnly(marker);
        byte[] plain = bare.writeValueAsBytes(local);
        // Negative control: annotations cannot protect a raw object when the mapper ignores them.
        assertTrue(new String(plain, java.nio.charset.StandardCharsets.UTF_8).contains(marker));
        var directory = new io.github.remixpc.cripta.e2ee.DeviceDirectory();
        var signing = io.github.remixpc.cripta.e2ee.DeviceKeys.SIGNING.generate();
        var secret = io.github.remixpc.cripta.e2ee.DeviceKeys.DECRYPTION.generate();
        var source = java.util.UUID.randomUUID();
        var target = java.util.UUID.randomUUID();
        directory.enroll(source, signing.getPublicKeysetHandle());
        directory.enroll(target, secret.getPublicKeysetHandle());
        var sender = new io.github.remixpc.cripta.e2ee.Sender(source, signing, directory, java.time.Clock.systemUTC());
        var sealed = sender.seal(plain, target, java.time.Duration.ofMinutes(1));
        java.util.Arrays.fill(plain, (byte) 0);
        String json = bare.writeValueAsString(sealed.bytes());
        assertFalse(json.contains(marker));
        assertArrayEquals(sealed.bytes(), bare.readValue(json, byte[].class));
        var gson = new Gson();
        assertFalse(gson.toJson(sealed).contains(marker));
        assertArrayEquals(sealed.bytes(), gson.fromJson(gson.toJson(sealed.bytes()), byte[].class));
    }

    @Test
    void ignoresAnnotationsWithoutExposingEndpointFields() {
        var dto = new ClienteMessage(123456789L, "DTO_PRIVATE_X97", "CPF_PRIVATE_X97", LocalDate.of(1991, 3, 2));
        var bare = JsonMapper.builder().disable(MapperFeature.USE_ANNOTATIONS)
                .changeDefaultVisibility(v -> v.with(com.fasterxml.jackson.annotation.JsonAutoDetect.Visibility.ANY))
                .disable(tools.jackson.databind.SerializationFeature.FAIL_ON_EMPTY_BEANS).build();
        assertEquals("{}", bare.writeValueAsString(dto));
        assertEquals("{}", new Gson().toJson(dto));
        var keys = StaticKeyProvider.builder().keyset(Purpose.AEAD, Keysets.generate(Purpose.AEAD)).build();
        var mapper = JsonMapper.builder().addModule(new CriptaJacksonModule(new FieldCipher(keys))).build();
        var json = mapper.writeValueAsString(dto);
        assertFalse(json.contains("DTO_PRIVATE_X97") || json.contains("CPF_PRIVATE_X97") || json.contains("123456789"));
        var result = mapper.readValue(json, ClienteMessage.class);
        assertEquals(dto.cpf(), result.cpf());
        assertEquals(dto.id(), result.id());
    }
}
