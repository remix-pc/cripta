package io.github.remixpc.cripta;

import org.junit.jupiter.api.Test;

import java.sql.DriverManager;
import java.time.Clock;
import java.time.Duration;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class TenantCipherTest {
    final JdbcSubjectKeyStore store = new JdbcSubjectKeyStore(
            () -> DriverManager.getConnection("jdbc:h2:mem:tenants;DB_CLOSE_DELAY=-1"), "cripta_tenant_key");
    {
        store.createTableIfMissing();
    }
    final TenantCipher cipher = new TenantCipher(TestKeys.all(), store, Duration.ZERO, Clock.systemUTC());

    @Test
    void valuesOnlyDecryptForTheirTenant() {
        String a = cipher.encrypt("acme", "segredo da acme", "Pedido.obs");
        byte[] b = cipher.encryptBytes("acme", new byte[]{1, 2}, "Pedido.doc");
        cipher.encrypt("globex", "x", "Pedido.obs");

        assertThat(a).startsWith("cripta1t:");
        assertThat(cipher.decrypt("acme", a, "Pedido.obs")).isEqualTo("segredo da acme");
        assertThat(cipher.decryptBytes("acme", b, "Pedido.doc")).containsExactly(1, 2);
        assertThatThrownBy(() -> cipher.decrypt("globex", a, "Pedido.obs"))
                .hasMessageContaining("wrong tenant").hasMessageNotContaining("segredo");
        assertThatThrownBy(() -> cipher.decrypt("acme", a, "Pedido.outro")).isInstanceOf(CriptaException.class);
    }

    @Test
    void forgettingATenantErasesItsData() {
        String v = cipher.encrypt("initech", "x", "c");

        assertThat(cipher.forget("initech")).isTrue();

        assertThatThrownBy(() -> cipher.decrypt("initech", v, "c"))
                .isInstanceOf(TenantCipher.TenantKeyMissingException.class);
    }

    @Test
    void tenantAndSubjectKeysAreSeparateDomains() {
        SubjectCipher subjects = new SubjectCipher(TestKeys.all(), store, Duration.ZERO, Clock.systemUTC());
        String t = cipher.encrypt("same-id", "x", "c");

        assertThatThrownBy(() -> subjects.decrypt("same-id", t.replace("cripta1t:", "cripta1s:"), "c"))
                .isInstanceOf(CriptaException.class);
    }
}
