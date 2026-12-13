package io.github.remixpc.cripta;

import com.google.crypto.tink.Aead;
import com.google.crypto.tink.KeysetHandle;
import org.junit.jupiter.api.Test;

import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class KeysetsTest {

    @Test
    void encryptedKeysetRoundTripsWithMasterKey() {
        String masterB64 = MasterKey.generateBase64();
        Aead master = MasterKey.fromBase64(masterB64);
        KeysetHandle handle = Keysets.generate(Purpose.AEAD);
        String json = Keysets.toEncryptedJson(handle, master, Purpose.AEAD);

        KeysetHandle loaded = Keysets.fromJson(json, Purpose.AEAD, MasterKey.fromBase64(masterB64), false);
        String value = new FieldCipher(p -> handle).encrypt("x", "c");

        assertThat(json).doesNotContain("\"value\"");
        assertThat(new FieldCipher(p -> loaded).decrypt(value, "c")).isEqualTo("x");
    }

    @Test
    void wrongMasterKeyFails() {
        String json = Keysets.toEncryptedJson(Keysets.generate(Purpose.AEAD),
                MasterKey.fromBase64(MasterKey.generateBase64()), Purpose.AEAD);
        Aead other = MasterKey.fromBase64(MasterKey.generateBase64());

        assertThatThrownBy(() -> Keysets.fromJson(json, Purpose.AEAD, other, false))
                .isInstanceOf(CriptaException.class);
    }

    @Test
    void cleartextKeysetNeedsExplicitFlag() {
        String json = Keysets.toCleartextJson(Keysets.generate(Purpose.AEAD));

        assertThatThrownBy(() -> Keysets.fromJson(json, Purpose.AEAD, null, false))
                .isInstanceOf(CriptaException.class)
                .hasMessageContaining("not encrypted");
        assertThat(Keysets.fromJson(json, Purpose.AEAD, null, true)).isNotNull();
    }

    @Test
    void masterKeyMustBe32Bytes() {
        assertThatThrownBy(() -> MasterKey.fromBase64("c2hvcnQ=")).hasMessageContaining("32 bytes");
        assertThatThrownBy(() -> MasterKey.fromBase64("not base64!!")).hasMessageContaining("Base64");
    }

    @Test
    void envProviderLoadsEncryptedKeyset() {
        String master = MasterKey.generateBase64();
        KeysetHandle handle = Keysets.generate(Purpose.AEAD);
        String json = Keysets.toEncryptedJson(handle, MasterKey.fromBase64(master), Purpose.AEAD);

        KeyProvider provider = EnvKeyProvider.from(Map.of("CRIPTA_MASTER_KEY", master, "CRIPTA_AEAD_KEYSET", json));
        String value = new FieldCipher(provider).encrypt("x", "c");

        assertThat(new FieldCipher(p -> handle).decrypt(value, "c")).isEqualTo("x");
    }

    @Test
    void missingKeysetHasHelpfulMessage() {
        KeyProvider empty = EnvKeyProvider.from(Map.of());

        assertThatThrownBy(() -> new FieldCipher(empty)).hasMessageContaining("CRIPTA_AEAD_KEYSET");
    }
}
