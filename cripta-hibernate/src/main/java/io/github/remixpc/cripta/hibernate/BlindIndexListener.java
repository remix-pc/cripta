package io.github.remixpc.cripta.hibernate;

import jakarta.persistence.PrePersist;
import jakarta.persistence.PreUpdate;

/**
 * Fills {@link BlindIndex} fields only. Prefer {@link CriptaListener}, which also handles {@link RowTag}.
 */
public class BlindIndexListener {
    @PrePersist
    @PreUpdate
    public void refresh(Object entity) {
        BlindIndexes.refresh(entity);
    }
}
