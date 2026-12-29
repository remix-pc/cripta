package io.github.remixpc.cripta;

import org.junit.jupiter.api.Test;

import java.sql.DriverManager;
import java.time.Clock;
import java.time.Duration;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class SubjectCipherTest {
    private final StaticKeyProvider keys = TestKeys.all();
    private final JdbcSubjectKeyStore store = new JdbcSubjectKeyStore(
            () -> DriverManager.getConnection("jdbc:h2:mem:subjects;DB_CLOSE_DELAY=-1"));
    {
        store.createTableIfMissing();
    }
    private final SubjectCipher cipher = new SubjectCipher(keys, store, Duration.ZERO, Clock.systemUTC());

    @Test
    void forgetMakesDataUnreadable() {
        String laudo = cipher.encrypt("paciente-1", "HIV negativo", "Laudo.texto");
        String outro = cipher.encrypt("paciente-2", "Gripe", "Laudo.texto");

        assertThat(laudo).startsWith("cripta1s:");
        assertThat(cipher.decrypt("paciente-1", laudo, "Laudo.texto")).isEqualTo("HIV negativo");

        assertThat(cipher.forget("paciente-1")).isTrue();

        assertThatThrownBy(() -> cipher.decrypt("paciente-1", laudo, "Laudo.texto"))
                .isInstanceOf(SubjectCipher.SubjectForgottenException.class);
        assertThat(cipher.decrypt("paciente-2", outro, "Laudo.texto")).isEqualTo("Gripe");
        assertThat(cipher.forget("paciente-1")).isFalse();
    }

    @Test
    void valuesAreBoundToSubjectAndContext() {
        String a = cipher.encrypt("p-a", "segredo", "Laudo.texto");
        cipher.encrypt("p-b", "x", "Laudo.texto");

        assertThatThrownBy(() -> cipher.decrypt("p-b", a, "Laudo.texto")).isInstanceOf(CriptaException.class);
        assertThatThrownBy(() -> cipher.decrypt("p-a", a, "Laudo.outro")).isInstanceOf(CriptaException.class);
    }

    @Test
    void subjectKeysAreStoredEncrypted() {
        cipher.encrypt("p-store", "x", "c");

        assertThat(store.load("p-store")).get().asString().contains("encryptedKeyset").doesNotContain("\"value\"");
    }

    @Test
    void anotherInstanceWithSameKeysReadsTheData() {
        String v = cipher.encrypt("p-shared", "x", "c");
        SubjectCipher other = new SubjectCipher(keys, store);

        assertThat(other.decrypt("p-shared", v, "c")).isEqualTo("x");
    }
}
