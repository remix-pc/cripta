package io.github.remixpc.cripta.r2dbc;

import io.github.remixpc.cripta.CriptaException;
import io.github.remixpc.cripta.FieldCipher;
import io.github.remixpc.cripta.JdbcSubjectKeyStore;
import io.github.remixpc.cripta.TenantCipher;
import org.junit.jupiter.api.Test;
import reactor.core.publisher.Mono;
import reactor.test.StepVerifier;

import java.sql.DriverManager;

import static org.assertj.core.api.Assertions.assertThat;

/** The tenant comes from the Reactor context, because thread-locals don't follow reactive chains. */
class TenantContextTest {
    @Test
    void usesTheTenantFromTheReactorContext() {
        var store = new JdbcSubjectKeyStore(() -> DriverManager.getConnection("jdbc:h2:mem:r2t;DB_CLOSE_DELAY=-1"),
                "cripta_tenant_key");
        store.createTableIfMissing();
        TenantCipher tenants = new TenantCipher(R2dbcApp.KEYS, store);
        var callbacks = new CriptaR2dbcCallbacks(new FieldCipher(R2dbcApp.KEYS), tenants);
        var nota = new R2dbcApp.Nota(1L, "ana", "segredo");

        StepVerifier.create(Mono.from(callbacks.onBeforeConvert(nota, null)))
                .expectErrorSatisfies(e -> assertThat(e).isInstanceOf(CriptaException.class)
                        .hasMessageContaining("No current tenant"))
                .verify();

        var encrypted = (R2dbcApp.Nota) Mono.from(callbacks.onBeforeConvert(nota, null))
                .contextWrite(CriptaR2dbcCallbacks.tenant("acme")).block();
        assertThat(TenantCipher.isTenantValue(encrypted.texto())).isTrue();
        assertThat(tenants.decrypt("acme", encrypted.texto(), "Nota.texto")).isEqualTo("segredo");

        var loaded = (R2dbcApp.Nota) Mono.from(callbacks.onAfterConvert(encrypted, null))
                .contextWrite(CriptaR2dbcCallbacks.tenant("acme")).block();
        assertThat(loaded.texto()).isEqualTo("segredo");
    }
}
