package io.github.remixpc.cripta.hibernate;

import io.github.remixpc.cripta.CriptaAudit;
import io.github.remixpc.cripta.CriptaTenant;
import org.hibernate.engine.spi.SharedSessionContractImplementor;
import org.hibernate.event.spi.PostDeleteEvent;
import org.hibernate.event.spi.PostDeleteEventListener;
import org.hibernate.event.spi.PostInsertEvent;
import org.hibernate.event.spi.PostInsertEventListener;
import org.hibernate.event.spi.PostLoadEvent;
import org.hibernate.event.spi.PostLoadEventListener;
import org.hibernate.event.spi.PostUpdateEvent;
import org.hibernate.event.spi.PostUpdateEventListener;
import org.hibernate.persister.entity.EntityPersister;

import java.lang.reflect.Field;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

/** Sends {@link CriptaAudit} events for entities with {@code @Encrypted} fields. Registered by the integrator. */
final class AuditListener implements PostLoadEventListener, PostInsertEventListener, PostUpdateEventListener,
        PostDeleteEventListener {
    private static final Map<Class<?>, Set<String>> ENCRYPTED = new ConcurrentHashMap<>();

    @Override
    public void onPostLoad(PostLoadEvent event) {
        if (CriptaAudit.enabled()) {
            send(CriptaAudit.Action.READ, event.getPersister(), event.getId(), null, event.getSession());
        }
    }

    @Override
    public void onPostInsert(PostInsertEvent event) {
        if (CriptaAudit.enabled()) {
            send(CriptaAudit.Action.INSERT, event.getPersister(), event.getId(), null, event.getSession());
        }
    }

    @Override
    public void onPostUpdate(PostUpdateEvent event) {
        if (CriptaAudit.enabled()) {
            send(CriptaAudit.Action.UPDATE, event.getPersister(), event.getId(), event.getDirtyProperties(),
                    event.getSession());
        }
    }

    @Override
    public void onPostDelete(PostDeleteEvent event) {
        if (CriptaAudit.enabled()) {
            send(CriptaAudit.Action.DELETE, event.getPersister(), event.getId(), null, event.getSession());
        }
    }

    @Override
    public boolean requiresPostCommitHandling(EntityPersister persister) {
        return false;
    }

    private static void send(CriptaAudit.Action action, EntityPersister persister, Object id, int[] dirty,
                             SharedSessionContractImplementor session) {
        Set<String> encrypted = ENCRYPTED.computeIfAbsent(persister.getMappedClass(), AuditListener::encryptedFields);
        if (encrypted.isEmpty()) {
            return;
        }
        List<String> fields = new ArrayList<>();
        if (dirty == null) {
            fields.addAll(encrypted);
        } else {
            String[] names = persister.getPropertyNames();
            for (int i : dirty) {
                if (encrypted.contains(names[i])) {
                    fields.add(names[i]);
                }
            }
            if (fields.isEmpty()) {
                return;
            }
        }
        Object tenant = session == null ? null : session.getTenantIdentifierValue();
        CriptaAudit.record(action, EncryptedType.simpleName(persister.getEntityName()), id, fields,
                tenant != null ? String.valueOf(tenant) : CriptaTenant.current());
    }

    private static Set<String> encryptedFields(Class<?> type) {
        Set<String> names = new java.util.TreeSet<>();
        for (Class<?> c = type; c != null && c != Object.class; c = c.getSuperclass()) {
            for (Field f : c.getDeclaredFields()) {
                if (f.isAnnotationPresent(Encrypted.class)) {
                    names.add(f.getName());
                }
            }
        }
        return Set.copyOf(names);
    }
}
