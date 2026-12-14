package io.github.remixpc.cripta.jdbc;

import io.github.remixpc.cripta.FieldCipher;
import io.github.remixpc.cripta.TenantCipher;
import org.springframework.core.Ordered;
import org.springframework.data.relational.core.mapping.event.AfterConvertCallback;
import org.springframework.data.relational.core.mapping.event.AfterSaveCallback;
import org.springframework.data.relational.core.mapping.event.BeforeConvertCallback;

/**
 * Encrypts {@link Encrypted} fields on save and decrypts them on load, for Spring Data JDBC: in the aggregate root and
 * in the objects it holds (embedded objects, referenced entities, and lists, sets and maps of them).
 *
 * <p>The object passed to {@code save} never holds ciphertext: an encrypted copy is written, then the fields of the
 * saved copy (decrypted, with the ids Spring Data set) are copied back. So {@code repo.save(e); e.getId()} works, a
 * failed save leaves the object as it was, and nested objects are replaced by equal ones that carry their ids.
 */
public final class CriptaJdbcCallbacks implements BeforeConvertCallback<Object>, AfterSaveCallback<Object>,
        AfterConvertCallback<Object>, Ordered {
    private final RelationalEncryption encryption;

    /** Creates the callbacks; {@code tenants} is null unless tenant keys are enabled. */
    public CriptaJdbcCallbacks(FieldCipher fields, TenantCipher tenants) {
        this.encryption = new RelationalEncryption(fields, tenants);
    }

    /** Runs after other callbacks (auditing, ids), right before the row is written. */
    @Override
    public int getOrder() {
        return Ordered.LOWEST_PRECEDENCE;
    }

    @Override
    public Object onBeforeConvert(Object aggregate) {
        return encryption.beforeConvert(aggregate);
    }

    @Override
    public Object onAfterSave(Object aggregate) {
        return encryption.afterSave(aggregate);
    }

    @Override
    public Object onAfterConvert(Object aggregate) {
        return encryption.afterConvert(aggregate);
    }
}
