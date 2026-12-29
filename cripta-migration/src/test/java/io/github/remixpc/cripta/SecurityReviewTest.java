package io.github.remixpc.cripta;

import org.junit.jupiter.api.Test;

import java.time.Clock;
import java.time.Duration;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/** Regression tests for the v0.9 security review. */
class SecurityReviewTest {
    @Test
    void plantedPasswordHashWithHugeCostIsRejectedWithoutRunningIt() {
        PasswordHasher hasher = new PasswordHasher();
        String huge = new PasswordHasher(new PasswordHasher.Params(19_456, 2, 1, 32), null).hash("x")
                .replaceFirst("m=19456,t=2,p=1", "m=4194304,t=100,p=1");
        hasher.verify("x", hasher.hash("x")); // warm up the library first: only the planted hash is timed
        long start = System.nanoTime();

        assertThat(hasher.verify("x", huge)).isFalse();
        assertThat(Duration.ofNanos(System.nanoTime() - start)).isLessThan(Duration.ofSeconds(1));
        assertThat(hasher.verify("x", hasher.hash("x"))).isTrue();
    }

    @Test
    void subjectIdsNeverAppearInMessages() {
        var store = new JdbcSubjectKeyStore(() -> java.sql.DriverManager.getConnection(
                "jdbc:h2:mem:sec;DB_CLOSE_DELAY=-1"));
        store.createTableIfMissing();
        SubjectCipher subjects = new SubjectCipher(TestKeys.all(), store, Duration.ZERO, Clock.systemUTC());
        String v = subjects.encrypt("123.456.789-09", "x", "c");
        subjects.forget("123.456.789-09");

        assertThatThrownBy(() -> subjects.decrypt("123.456.789-09", v, "c"))
                .isInstanceOf(SubjectCipher.SubjectForgottenException.class)
                .hasMessageNotContaining("123.456")
                .satisfies(e -> assertThat(((SubjectCipher.SubjectForgottenException) e).subjectId())
                        .isEqualTo("123.456.789-09"));
    }

    @Test
    void ownerIdsWithControlCharactersAreRejected() {
        var store = new JdbcSubjectKeyStore(() -> java.sql.DriverManager.getConnection(
                "jdbc:h2:mem:sec2;DB_CLOSE_DELAY=-1"), "cripta_tenant_key");
        store.createTableIfMissing();
        TenantCipher tenants = new TenantCipher(TestKeys.all(), store);

        assertThatThrownBy(() -> tenants.encrypt("acme\u0000evil", "x", "c")).hasMessageContaining("control");
    }
}
