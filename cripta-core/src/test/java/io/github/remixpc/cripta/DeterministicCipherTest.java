package io.github.remixpc.cripta;

import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class DeterministicCipherTest {
    private final DeterministicCipher cipher = new DeterministicCipher(TestKeys.all());

    @Test
    void sameInputSameOutput() {
        String a = cipher.encrypt("maria@x.com", "Cliente.email");

        assertThat(a).startsWith("cripta1d:").isEqualTo(cipher.encrypt("maria@x.com", "Cliente.email"));
        assertThat(cipher.decrypt(a, "Cliente.email")).isEqualTo("maria@x.com");
    }

    @Test
    void contextChangesOutputAndIsChecked() {
        String a = cipher.encrypt("x", "A.a");

        assertThat(cipher.encrypt("x", "B.b")).isNotEqualTo(a);
        assertThatThrownBy(() -> cipher.decrypt(a, "B.b")).isInstanceOf(CriptaException.class);
    }

    @Test
    void contextsWithSeparatorsDoNotCollide() {
        assertThat(cipher.encrypt("x", "a|b")).isNotEqualTo(cipher.encrypt("x", "a|b "));
    }
}
