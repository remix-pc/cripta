package io.github.remixpc.cripta.r2dbc;

import io.github.remixpc.cripta.CriptaTenant;
import io.github.remixpc.cripta.FieldCipher;
import io.github.remixpc.cripta.TenantCipher;
import io.github.remixpc.cripta.jdbc.Encrypted;
import io.github.remixpc.cripta.jdbc.RelationalEncryption;
import org.reactivestreams.Publisher;
import org.springframework.core.Ordered;
import org.springframework.data.r2dbc.mapping.OutboundRow;
import org.springframework.data.r2dbc.mapping.event.AfterConvertCallback;
import org.springframework.data.r2dbc.mapping.event.AfterSaveCallback;
import org.springframework.data.r2dbc.mapping.event.BeforeConvertCallback;
import org.springframework.data.relational.core.sql.SqlIdentifier;
import reactor.core.publisher.Mono;
import reactor.util.context.Context;

import java.util.concurrent.Callable;

/**
 * Encrypts {@link Encrypted} fields on save and decrypts them on load, for Spring Data R2DBC. Same annotation, same
 * column format and same behavior as {@code CriptaJdbcCallbacks}: the object passed to {@code save} never holds
 * ciphertext and receives the generated id.
 *
 * <p>Encryption runs on the subscribing thread; each value takes about a microsecond, so it needs no scheduler of its
 * own. With tenant keys, put the tenant in the Reactor context, since thread-locals don't follow reactive chains:
 * {@code repo.save(fatura).contextWrite(CriptaR2dbcCallbacks.tenant("acme"))}.
 */
public final class CriptaR2dbcCallbacks implements BeforeConvertCallback<Object>, AfterSaveCallback<Object>,
        AfterConvertCallback<Object>, Ordered {
    /** Reactor context key that holds the tenant id. */
    public static final String TENANT_KEY = "cripta.tenant";

    private final RelationalEncryption encryption;

    /** A context with {@code tenantId} as the tenant, for {@code contextWrite}. */
    public static Context tenant(String tenantId) {
        return Context.of(TENANT_KEY, tenantId);
    }

    /** Creates the callbacks; {@code tenants} is null unless tenant keys are enabled. */
    public CriptaR2dbcCallbacks(FieldCipher fields, TenantCipher tenants) {
        this.encryption = new RelationalEncryption(fields, tenants);
    }

    /** Runs after other callbacks (auditing, ids), right before the row is written. */
    @Override
    public int getOrder() {
        return Ordered.LOWEST_PRECEDENCE;
    }

    @Override
    public Publisher<Object> onBeforeConvert(Object entity, SqlIdentifier table) {
        return run(() -> encryption.beforeConvert(entity));
    }

    @Override
    public Publisher<Object> onAfterSave(Object entity, OutboundRow outboundRow, SqlIdentifier table) {
        return run(() -> encryption.afterSave(entity));
    }

    @Override
    public Publisher<Object> onAfterConvert(Object entity, SqlIdentifier table) {
        return run(() -> encryption.afterConvert(entity));
    }

    /** Runs {@code body} with the tenant from the Reactor context, if there is one. */
    private static Mono<Object> run(Callable<Object> body) {
        return Mono.deferContextual(context -> {
            String tenant = context.getOrDefault(TENANT_KEY, null);
            return Mono.fromCallable(tenant == null ? body : () -> CriptaTenant.call(tenant, body));
        });
    }
}
