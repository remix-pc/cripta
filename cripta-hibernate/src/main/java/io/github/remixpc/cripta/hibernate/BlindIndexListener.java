package io.github.remixpc.cripta.hibernate;

import jakarta.persistence.PrePersist;
import jakarta.persistence.PreUpdate;

/**
 * JPA entity listener that fills {@link BlindIndex} fields. Declare it on every entity that has blind indexes:
 * {@code @EntityListeners(BlindIndexListener.class)}. Startup fails if it is missing.
 */
public class BlindIndexListener {
    @PrePersist
    @PreUpdate
    public void refresh(Object entity) {
        BlindIndexes.refresh(entity);
    }
}
