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
        var events = sessionFactory.getEventListenerRegistry();
        AuditListener audit = new AuditListener();
        events.appendListeners(org.hibernate.event.spi.EventType.POST_LOAD, audit);
        events.appendListeners(org.hibernate.event.spi.EventType.POST_INSERT, audit);
        events.appendListeners(org.hibernate.event.spi.EventType.POST_UPDATE, audit);
        events.appendListeners(org.hibernate.event.spi.EventType.POST_DELETE, audit);
        for (PersistentClass entity : metadata.getEntityBindings()) {
            Class<?> type = entity.getMappedClass();
            if (type == null) {
                continue;
            }
            collectColumns(entity, type);
            if (RowTags.hasRowTag(type) && !declares(type, CriptaListener.class)) {
                throw new CriptaException(type.getName() + " has a @RowTag field but does not declare "
                        + "@EntityListeners(CriptaListener.class)");
            }
            if (SearchIndexes.hasSearchIndexes(type) && !declares(type, CriptaListener.class)) {
                throw new CriptaException(type.getName() + " has @SearchIndex fields but does not declare "
                        + "@EntityListeners(CriptaListener.class)");
            }
            if (BlindIndexes.hasBlindIndexes(type) && !declares(type, CriptaListener.class)
                    && !declares(type, BlindIndexListener.class)) {
                throw new CriptaException(type.getName() + " has @BlindIndex fields but does not declare "
                        + "@EntityListeners(CriptaListener.class)");
            }
        }
    }

    /** Records each simple @Encrypted column so jobs and the actuator endpoint can find them. */
    private static void collectColumns(PersistentClass entity, Class<?> type) {
        if (entity.getIdentifier() == null || entity.getIdentifier().getColumns().size() != 1) {
            return;
        }
        String idColumn = entity.getIdentifier().getColumns().get(0).getName();
        String table = entity.getTable().getName();
        String tenantColumn = tenantColumn(entity, type);
        for (org.hibernate.mapping.Property property : entity.getPropertyClosure()) {
            java.lang.reflect.Field field = field(type, property.getName());
            Encrypted encrypted = field == null ? null : field.getAnnotation(Encrypted.class);
            if (encrypted == null || property.getColumns().size() != 1) {
                continue;
            }
            String context = encrypted.context().isBlank()
                    ? EncryptedType.simpleName(field.getDeclaringClass().getName()) + "." + field.getName()
                    : encrypted.context();
            CriptaRegistry.addColumn(new EncryptedColumn(EncryptedType.simpleName(type.getName()), field.getName(),
                    table, idColumn, property.getColumns().get(0).getName(), context, encrypted.mode(),
                    field.getType() == byte[].class, tenantColumn));
        }
        String entityName = EncryptedType.simpleName(type.getName());
        for (BlindIndexes.Binding b : BlindIndexes.bindings(type)) {
            addIndex(entity, entityName, table, idColumn, tenantColumn, b.source(), b.index(), b.name(), false,
                    b.annotation().normalize(), b.annotation().bytes(), null, 0, 0);
        }
        for (SearchIndexes.Binding b : SearchIndexes.bindings(type)) {
            SearchIndex a = b.annotation();
            addIndex(entity, entityName, table, idColumn, tenantColumn, b.source(), b.index(), b.name(), true,
                    a.normalize(), a.bytes(), a.kind(), a.minLength(), a.maxLength());
        }
    }

    /** Records an index whose source is a single {@code @Encrypted} String column; others can't be reindexed by SQL. */
    private static void addIndex(PersistentClass entity, String entityName, String table, String idColumn,
                                 String tenantColumn, java.lang.reflect.Field source, java.lang.reflect.Field index,
                                 String name, boolean search, io.github.remixpc.cripta.Normalize normalize, int bytes,
                                 io.github.remixpc.cripta.SearchKind kind, int minLength, int maxLength) {
        Encrypted encrypted = source.getAnnotation(Encrypted.class);
        if (encrypted == null || source.getType() != String.class) {
            return;
        }
        String sourceColumn = singleColumn(entity, source.getName());
        String indexColumn = singleColumn(entity, index.getName());
        if (sourceColumn == null || indexColumn == null) {
            return;
        }
        String context = encrypted.context().isBlank()
                ? EncryptedType.simpleName(source.getDeclaringClass().getName()) + "." + source.getName()
                : encrypted.context();
        CriptaRegistry.addIndex(new IndexColumn(entityName, table, idColumn, sourceColumn, context, encrypted.mode(),
                indexColumn, name, search, normalize, bytes, kind, minLength, maxLength, tenantColumn));
    }

    private static String singleColumn(PersistentClass entity, String property) {
        try {
            var columns = entity.getRecursiveProperty(property).getColumns();
            return columns.size() == 1 ? columns.get(0).getName() : null;
        } catch (org.hibernate.MappingException e) {
            return null;
        }
    }

    /** The column of the {@code @TenantId} or {@link TenantColumn} field, if there is one. */
    private static String tenantColumn(PersistentClass entity, Class<?> type) {
        for (Class<?> c = type; c != null && c != Object.class; c = c.getSuperclass()) {
            for (java.lang.reflect.Field f : c.getDeclaredFields()) {
                if (f.isAnnotationPresent(org.hibernate.annotations.TenantId.class)
                        || f.isAnnotationPresent(TenantColumn.class)) {
                    try {
                        var columns = entity.getRecursiveProperty(f.getName()).getColumns();
                        return columns.size() == 1 ? columns.get(0).getName() : null;
                    } catch (org.hibernate.MappingException e) {
                        return null;
                    }
                }
            }
        }
        return null;
    }

    private static java.lang.reflect.Field field(Class<?> type, String name) {
        for (Class<?> c = type; c != null && c != Object.class; c = c.getSuperclass()) {
            try {
                return c.getDeclaredField(name);
            } catch (NoSuchFieldException ignored) {
                // superclass
            }
        }
        return null;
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
