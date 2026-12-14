package io.github.remixpc.cripta.hibernate;

import io.github.remixpc.cripta.CriptaException;
import jakarta.persistence.EntityListeners;
import org.hibernate.boot.Metadata;
import org.hibernate.boot.spi.BootstrapContext;
import org.hibernate.engine.spi.SessionFactoryImplementor;
import org.hibernate.integrator.spi.Integrator;
import org.hibernate.mapping.PersistentClass;

import java.util.Arrays;

/**
 * Checks at startup that every entity with {@link BlindIndex} or {@link RowTag} fields declares
 * {@link CriptaListener}, so a forgotten listener fails fast instead of silently storing empty indexes or tags. Discovered through
 * {@code META-INF/services}.
 */
public class CriptaIntegrator implements Integrator {
    @Override
    public void integrate(Metadata metadata, BootstrapContext bootstrapContext,
                          SessionFactoryImplementor sessionFactory) {
        for (PersistentClass entity : metadata.getEntityBindings()) {
            Class<?> type = entity.getMappedClass();
            if (type == null) {
                continue;
            }
            if (RowTags.hasRowTag(type) && !declares(type, CriptaListener.class)) {
                throw new CriptaException(type.getName() + " has a @RowTag field but does not declare "
                        + "@EntityListeners(CriptaListener.class)");
            }
            if (BlindIndexes.hasBlindIndexes(type) && !declares(type, CriptaListener.class)
                    && !declares(type, BlindIndexListener.class)) {
                throw new CriptaException(type.getName() + " has @BlindIndex fields but does not declare "
                        + "@EntityListeners(CriptaListener.class)");
            }
        }
    }

    private static boolean declares(Class<?> type, Class<?> listener) {
        for (Class<?> c = type; c != null && c != Object.class; c = c.getSuperclass()) {
            EntityListeners listeners = c.getAnnotation(EntityListeners.class);
            if (listeners != null && Arrays.asList(listeners.value()).contains(listener)) {
                return true;
            }
        }
        return false;
    }
}
