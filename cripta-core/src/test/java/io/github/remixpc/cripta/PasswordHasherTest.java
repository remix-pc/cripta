package io.github.remixpc.cripta;

import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class PasswordHasherTest {
    private final PasswordHasher hasher = new PasswordHasher();

    @Test
    void hashesWithArgon2idOwaspParams() {
        String stored = hasher.hash("correct horse battery staple");

        assertThat(stored).startsWith("$argon2id$v=19$m=19456,t=2,p=1$");
        assertThat(hasher.hash("correct horse battery staple")).isNotEqualTo(stored);
        assertThat(hasher.verify("correct horse battery staple", stored)).isTrue();
        assertThat(hasher.verify("wrong", stored)).isFalse();
    }

    @Test
    void pepperIsRequiredToVerify() {
        PasswordHasher peppered = new PasswordHasher(PasswordHasher.Params.owasp(), "segredo-fora-do-banco");
        String stored = peppered.hash("senha123!");

        assertThat(peppered.verify("senha123!", stored)).isTrue();
        assertThat(hasher.verify("senha123!", stored)).isFalse();
    }

    @Test
    void detectsWeakerHashes() {
        PasswordHasher stronger = new PasswordHasher(new PasswordHasher.Params(32_768, 3, 1, 32), null);
        String old = hasher.hash("x1");

        assertThat(hasher.needsRehash(old)).isFalse();
        assertThat(stronger.needsRehash(old)).isTrue();
        assertThat(stronger.verify("x1", old)).isTrue();
        assertThat(hasher.needsRehash("$2a$10$bcrypt-legacy")).isTrue();
    }

    @Test
    void rejectsBadInput() {
        assertThat(hasher.verify("x", "not-a-hash")).isFalse();
        assertThat(hasher.verify("x", null)).isFalse();
        assertThatThrownBy(() -> hasher.hash("")).isInstanceOf(CriptaException.class);
        assertThatThrownBy(() -> new PasswordHasher.Params(1024, 1, 1, 16)).isInstanceOf(CriptaException.class);
    }
}
