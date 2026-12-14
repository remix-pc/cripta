package io.github.remixpc.cripta.jdbc;

import io.github.remixpc.cripta.CriptaException;
import io.github.remixpc.cripta.CriptaTenant;
import io.github.remixpc.cripta.FieldCipher;
import io.github.remixpc.cripta.TenantCipher;
import org.springframework.core.Ordered;
import org.springframework.data.relational.core.mapping.event.AfterConvertCallback;
import org.springframework.data.relational.core.mapping.event.AfterSaveCallback;
import org.springframework.data.relational.core.mapping.event.BeforeConvertCallback;
import org.springframework.objenesis.SpringObjenesis;

import java.lang.reflect.Field;
import java.lang.reflect.Modifier;
import java.lang.reflect.RecordComponent;
import java.util.ArrayList;
import java.util.IdentityHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Encrypts {@link Encrypted} fields on save and decrypts them on load, for Spring Data JDBC.
 *
 * <p>The object passed to {@code save} is never changed to ciphertext: a copy is encrypted and written, then the
 * columns Spring Data set on the copy (id, version) are copied back, so {@code repo.save(e); e.getId()} still works
 * and a failed save leaves the object as it was.
 */
public final class CriptaJdbcCallbacks implements BeforeConvertCallback<Object>, AfterSaveCallback<Object>,
        AfterConvertCallback<Object>, Ordered {
    private record Binding(Field field, String context, boolean binary) {
    }

    private static final SpringObjenesis OBJENESIS = new SpringObjenesis();
    private static final ThreadLocal<IdentityHashMap<Object, Object>> ORIGINALS =
            ThreadLocal.withInitial(IdentityHashMap::new);

    private final FieldCipher fields;
    private final TenantCipher tenants;
    private final Map<Class<?>, List<Binding>> bindings = new ConcurrentHashMap<>();

    public CriptaJdbcCallbacks(FieldCipher fields, TenantCipher tenants) {
        this.fields = fields;
        this.tenants = tenants;
    }

    /** Runs after other callbacks (auditing, ids), right before the row is written. */
    @Override
    public int getOrder() {
        return Ordered.LOWEST_PRECEDENCE;
    }

    @Override
    public Object onBeforeConvert(Object aggregate) {
        List<Binding> list = bindings(aggregate.getClass());
        if (list.isEmpty()) {
            return aggregate;
        }
        Map<Field, Object> encrypted = new java.util.HashMap<>();
        for (Binding b : list) {
            Object value = get(b, aggregate);
            encrypted.put(b.field(), value == null ? null : encrypt(b, value));
        }
        Object copy = copy(aggregate, encrypted);
        IdentityHashMap<Object, Object> originals = ORIGINALS.get();
        if (originals.size() > 1000) {
            originals.clear(); // saves that failed never reached onAfterSave
        }
        originals.put(copy, aggregate);
        return copy;
    }

    @Override
    public Object onAfterSave(Object aggregate) {
        Object original = ORIGINALS.get().remove(aggregate);
        if (original != null && !aggregate.getClass().isRecord()) {
            List<Field> encryptedFields = bindings(aggregate.getClass()).stream().map(Binding::field).toList();
            for (Field f : instanceFields(aggregate.getClass())) {
                if (!encryptedFields.contains(f)) {
                    set(f, original, read(f, aggregate)); // id, version and anything else Spring Data set
                }
            }
            return original;
        }
        return onAfterConvert(aggregate);
    }

    @Override
    public Object onAfterConvert(Object aggregate) {
        List<Binding> list = bindings(aggregate.getClass());
        if (list.isEmpty()) {
            return aggregate;
        }
        Map<Field, Object> plain = new java.util.HashMap<>();
        for (Binding b : list) {
            Object value = get(b, aggregate);
            plain.put(b.field(), value == null ? null : decrypt(b, value));
        }
        if (aggregate.getClass().isRecord()) {
            return copy(aggregate, plain);
        }
        plain.forEach((f, v) -> set(f, aggregate, v)); // a freshly loaded instance: safe to change
        return aggregate;
    }

    private Object encrypt(Binding b, Object value) {
        String tenant = tenants == null ? null : CriptaTenant.current();
        if (tenants != null && tenant == null) {
            throw new CriptaException("No current tenant for " + b.context() + ". Use CriptaTenant.run(...) or a "
                    + "TenantResolver bean.");
        }
        if (b.binary()) {
            return tenant != null ? tenants.encryptBytes(tenant, (byte[]) value, b.context())
                    : fields.encryptBytes((byte[]) value, b.context());
        }
        return tenant != null ? tenants.encrypt(tenant, (String) value, b.context())
                : fields.encrypt((String) value, b.context());
    }

    private Object decrypt(Binding b, Object value) {
        if (b.binary()) {
            byte[] bytes = (byte[]) value;
            return TenantCipher.isTenantValue(bytes) ? requireTenants().decryptBytes(requireTenant(), bytes, b.context())
                    : fields.decryptBytes(bytes, b.context());
        }
        String text = (String) value;
        return TenantCipher.isTenantValue(text) ? requireTenants().decrypt(requireTenant(), text, b.context())
                : fields.decrypt(text, b.context());
    }

    private TenantCipher requireTenants() {
        if (tenants == null) {
            throw new CriptaException("Found a tenant-encrypted value but tenant keys are not configured");
        }
        return tenants;
    }

    private static String requireTenant() {
        String tenant = CriptaTenant.current();
        if (tenant == null) {
            throw new CriptaException("No current tenant to decrypt a tenant-encrypted value");
        }
        return tenant;
    }

    /** A copy of {@code source} with some fields replaced; records go through their canonical constructor. */
    private static Object copy(Object source, Map<Field, Object> replaced) {
        Class<?> type = source.getClass();
        try {
            if (type.isRecord()) {
                RecordComponent[] components = type.getRecordComponents();
                Object[] args = new Object[components.length];
                Class<?>[] types = new Class<?>[components.length];
                for (int i = 0; i < components.length; i++) {
                    Field f = type.getDeclaredField(components[i].getName());
                    f.setAccessible(true);
                    args[i] = replaced.containsKey(f) ? replaced.get(f) : f.get(source);
                    types[i] = components[i].getType();
                }
                var ctor = type.getDeclaredConstructor(types);
                ctor.setAccessible(true);
                return ctor.newInstance(args);
            }
            Object copy = OBJENESIS.newInstance(type);
            for (Field f : instanceFields(type)) {
                set(f, copy, replaced.containsKey(f) ? replaced.get(f) : read(f, source));
            }
            return copy;
        } catch (ReflectiveOperationException e) {
            throw new CriptaException("Cannot copy " + type.getName() + " to encrypt it", e);
        }
    }

    private List<Binding> bindings(Class<?> type) {
        return bindings.computeIfAbsent(type, t -> {
            List<Binding> result = new ArrayList<>();
            for (Field f : instanceFields(t)) {
                Encrypted a = f.getAnnotation(Encrypted.class);
                if (a == null) {
                    continue;
                }
                if (f.getType() != String.class && f.getType() != byte[].class) {
                    throw new CriptaException("@Encrypted (Spring Data JDBC) supports String and byte[] only: "
                            + t.getName() + "." + f.getName());
                }
                String context = a.context().isBlank() ? f.getDeclaringClass().getSimpleName() + "." + f.getName()
                        : a.context();
                result.add(new Binding(f, context, f.getType() == byte[].class));
            }
            return List.copyOf(result);
        });
    }

    private static List<Field> instanceFields(Class<?> type) {
        List<Field> result = new ArrayList<>();
        for (Class<?> c = type; c != null && c != Object.class; c = c.getSuperclass()) {
            for (Field f : c.getDeclaredFields()) {
                if (!Modifier.isStatic(f.getModifiers()) && !f.isSynthetic()) {
                    f.setAccessible(true);
                    result.add(f);
                }
            }
        }
        return result;
    }

    private static Object get(Binding b, Object target) {
        return read(b.field(), target);
    }

    private static Object read(Field f, Object target) {
        try {
            return f.get(target);
        } catch (IllegalAccessException e) {
            throw new CriptaException("Cannot read " + f.getName(), e);
        }
    }

    private static void set(Field f, Object target, Object value) {
        try {
            f.set(target, value);
        } catch (IllegalAccessException e) {
            throw new CriptaException("Cannot write " + f.getName(), e);
        }
    }
}
