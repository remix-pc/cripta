package io.github.remixpc.cripta.hibernate;

import io.github.remixpc.cripta.CriptaException;

/** A row failed its {@link RowTag} check: encrypted values were moved from another row or changed outside the app. */
public class RowTamperedException extends CriptaException {
    /** The row {@code id} of {@code entity} failed its row tag check. */
    public RowTamperedException(String entity, Object id) {
        super("Row integrity check failed for " + entity + " id=" + id
                + ": encrypted values were swapped with another row or changed outside the application");
    }
}
