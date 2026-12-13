package io.github.remixpc.cripta;

import com.google.crypto.tink.KeysetHandle;
import org.junit.jupiter.api.Test;

import java.util.Base64;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class FieldCipherTest {

    private static FieldCipher cipher(KeysetHandle handle) {
        return new FieldCipher(StaticKeyProvider.builder().keyset(Purpose.AEAD, handle).build());
    }

    private final FieldCipher cipher = cipher(Keysets.generate(Purpose.AEAD));

    @Test
    void roundTripsText() {
        String stored = cipher.encrypt("123.456.789-09", "Cliente.cpf");

        assertThat(stored).startsWith("cripta1:").doesNotContain("123.456");
        assertThat(cipher.decrypt(stored, "Cliente.cpf")).isEqualTo("123.456.789-09");
    }

    @Test
    void roundTripsUnicodeAndEmpty() {
        assertThat(cipher.decrypt(cipher.encrypt("São Paulo ✓", "c"), "c")).isEqualTo("São Paulo ✓");
        assertThat(cipher.decrypt(cipher.encrypt("", "c"), "c")).isEmpty();
    }

    @Test
    void roundTripsBytes() {
        byte[] data = {1, 2, 3, 0, -1};
        byte[] stored = cipher.encryptBytes(data, "Doc.file");

        assertThat(stored[0]).isEqualTo((byte) 1);
        assertThat(cipher.decryptBytes(stored, "Doc.file")).containsExactly(data);
    }

    @Test
    void nullStaysNull() {
        assertThat(cipher.encrypt(null, "c")).isNull();
        assertThat(cipher.decrypt(null, "c")).isNull();
        assertThat(cipher.encryptBytes(null, "c")).isNull();
        assertThat(cipher.decryptBytes(null, "c")).isNull();
    }

    @Test
    void isRandomized() {
        assertThat(cipher.encrypt("same", "c")).isNotEqualTo(cipher.encrypt("same", "c"));
    }

    @Test
    void wrongContextFails() {
        String stored = cipher.encrypt("secret", "Cliente.cpf");

        assertThatThrownBy(() -> cipher.decrypt(stored, "Cliente.telefone"))
                .isInstanceOf(CriptaException.class)
                .hasMessageNotContaining("secret");
    }

    @Test
    void tamperedValueFails() {
        String stored = cipher.encrypt("secret", "c");
        byte[] raw = Base64.getUrlDecoder().decode(stored.substring(FieldCipher.TEXT_PREFIX.length()));
        raw[raw.length - 1] ^= 1;
        String tampered = "cripta1:" + Base64.getUrlEncoder().withoutPadding().encodeToString(raw);

        assertThatThrownBy(() -> cipher.decrypt(tampered, "c")).isInstanceOf(CriptaException.class);
    }

    @Test
    void otherKeyFails() {
        String stored = cipher.encrypt("secret", "c");
        FieldCipher other = cipher(Keysets.generate(Purpose.AEAD));

        assertThatThrownBy(() -> other.decrypt(stored, "c")).isInstanceOf(CriptaException.class);
    }

    @Test
    void plaintextIsRejected() {
        assertThat(FieldCipher.isEncrypted("123.456.789-09")).isFalse();
        assertThatThrownBy(() -> cipher.decrypt("123.456.789-09", "c")).isInstanceOf(CriptaException.class);
    }

    @Test
    void blankContextIsRejected() {
        assertThatThrownBy(() -> cipher.encrypt("x", " ")).isInstanceOf(CriptaException.class);
    }

    @Test
    void detectsWhichValuesUseThePrimaryKey() {
        KeysetHandle v1 = Keysets.generate(Purpose.AEAD);
        FieldCipher old = cipher(v1);
        String text = old.encrypt("x", "c");
        byte[] bin = old.encryptBytes(new byte[]{1}, "c");
        FieldCipher rotated = cipher(Keysets.rotate(v1, Purpose.AEAD));

        assertThat(old.usesPrimaryKey(text)).isTrue();
        assertThat(old.usesPrimaryKey(bin)).isTrue();
        assertThat(rotated.usesPrimaryKey(text)).isFalse();
        assertThat(rotated.usesPrimaryKey(bin)).isFalse();
        assertThat(rotated.usesPrimaryKey(rotated.encrypt("x", "c"))).isTrue();
        assertThat(rotated.usesPrimaryKey("plain")).isFalse();
    }

    @Test
    void kmsUriWithoutModuleExplainsWhatToAdd() {
        assertThatThrownBy(() -> MasterKey.fromKms("aws-kms://arn:aws:kms:secret-account"))
                .hasMessageContaining("cripta-kms-aws").hasMessageNotContaining("secret-account");
    }

    @Test
    void oldDataDecryptsAfterRotation() {
        KeysetHandle v1 = Keysets.generate(Purpose.AEAD);
        String old = cipher(v1).encrypt("antigo", "c");

        KeysetHandle v2 = Keysets.rotate(v1, Purpose.AEAD);
        FieldCipher rotated = cipher(v2);
        String fresh = rotated.encrypt("novo", "c");

        assertThat(rotated.decrypt(old, "c")).isEqualTo("antigo");
        assertThat(rotated.decrypt(fresh, "c")).isEqualTo("novo");
        assertThatThrownBy(() -> cipher(v1).decrypt(fresh, "c")).isInstanceOf(CriptaException.class);
    }
}
