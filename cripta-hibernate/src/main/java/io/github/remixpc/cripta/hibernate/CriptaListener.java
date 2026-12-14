package io.github.remixpc.cripta.hibernate;

import jakarta.persistence.PostLoad;
import jakarta.persistence.PrePersist;
import jakarta.persistence.PreUpdate;

/**
 * JPA entity listener for {@link BlindIndex} and {@link RowTag}: fills them before writes and checks row tags after
 * loads. Declare it on entities that use either: {@code @EntityListeners(CriptaListener.class)}. Startup fails if it
 * is missing.
 */
public class CriptaListener {
    @PrePersist
    @PreUpdate
    public void beforeWrite(Object entity) {
        BlindIndexes.refresh(entity);
        SearchIndexes.refresh(entity);
        RowTags.refresh(entity);
    }

    @PostLoad
    public void afterLoad(Object entity) {
        RowTags.verify(entity);
    }
}
