package io.github.remixpc.cripta.hibernate;

import jakarta.persistence.PrePersist;
import jakarta.persistence.PreUpdate;

/**
 * Fills {@link BlindIndex} fields only. Prefer {@link CriptaListener}, which also handles {@link RowTag}.
 */
public class BlindIndexListener {
    /** Recomputes the blind and search indexes of {@code entity} before it is written. */
    @PrePersist
    @PreUpdate
    public void refresh(Object entity) {
        BlindIndexes.refresh(entity);
    }
}
