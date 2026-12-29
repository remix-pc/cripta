package io.github.remixpc.cripta.jdbc;

import io.github.remixpc.cripta.CriptaException;
import io.github.remixpc.cripta.CriptaTenant;
import io.github.remixpc.cripta.FieldCipher;
import io.github.remixpc.cripta.TenantCipher;
import org.springframework.objenesis.SpringObjenesis;

import java.lang.reflect.Field;
import java.lang.reflect.Modifier;
import java.lang.reflect.ParameterizedType;
import java.lang.reflect.RecordComponent;
import java.lang.reflect.Type;
import java.util.ArrayList;
import java.util.Collection;
import java.lang.ref.ReferenceQueue;
import java.lang.ref.WeakReference;
import java.util.HashSet;

import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.SortedMap;
import java.util.SortedSet;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Encrypts and decrypts {@link Encrypted} fields of Spring Data Relational aggregates. Shared by the JDBC and R2DBC
 * callbacks, which document the behavior.
 */
@io.github.remixpc.cripta.Internal
public final class RelationalEncryption {
    /** How to handle one field of a class. */
    private record Plan(Field field, String context, boolean binary, boolean encrypted) {
    }

    private static final SpringObjenesis OBJENESIS = new SpringObjenesis();
    /** Encrypted copy to the object passed to save. Not thread-local: reactive saves can switch threads. */
    private final transient ReferenceQueue<Object> stale = new ReferenceQueue<>();
    private final transient Map<IdentityRef, WeakReference<Object>> originals = new ConcurrentHashMap<>();

    // Failed and cancelled saves never call afterSave. Keep neither the plaintext nor the copy alive.
    private static final class IdentityRef extends WeakReference<Object> {
        private final int hash;

        IdentityRef(Object value, ReferenceQueue<Object> queue) {
            super(value, queue);
            hash = System.identityHashCode(value);
        }

        @Override public int hashCode() { return hash; }

        @Override public boolean equals(Object other) {
            Object current = get();
            return this == other || current != null && other instanceof IdentityRef ref && ref.refersTo(current);
        }
    }

    private void expunge() {
        for (var ref = stale.poll(); ref != null; ref = stale.poll()) originals.remove(ref);
    }

    private final FieldCipher fields;
    private final TenantCipher tenants;
    /** Per class: the fields to encrypt or to walk into. Empty when nothing below the class is encrypted. */
    private final Map<Class<?>, List<Plan>> plans = new ConcurrentHashMap<>();

    /** @param tenants null unless tenant keys are enabled */
    public RelationalEncryption(FieldCipher fields, TenantCipher tenants) {
        this.fields = fields;
        this.tenants = tenants;
    }

    /** An encrypted copy to write, or {@code aggregate} itself when it has no encrypted fields. */
    public Object beforeConvert(Object aggregate) {
        if (plan(aggregate.getClass()).isEmpty()) {
            return aggregate;
        }
        Object copy = convert(aggregate, true);
        expunge();
        if (!aggregate.getClass().isRecord()) {
            originals.put(new IdentityRef(copy, stale), new WeakReference<>(aggregate));
        }
        return copy;
    }

    /** The object passed to save, updated from the saved copy; or a decrypted copy when it can't be updated. */
    public Object afterSave(Object aggregate) {
        expunge();
        var ref = originals.remove(new IdentityRef(aggregate, null));
        Object original = ref == null ? null : ref.get();
        Object plain = afterConvert(aggregate);
        if (original == null || original.getClass().isRecord() || original.getClass() != plain.getClass()) {
            return plain;
        }
        for (Field f : instanceFields(original.getClass())) {
            set(f, original, read(f, plain));
        }
        return original;
    }

    /** {@code aggregate} with its encrypted fields decrypted (a copy). */
    public Object afterConvert(Object aggregate) {
        return plan(aggregate.getClass()).isEmpty() ? aggregate : convert(aggregate, false);
    }

    /** A copy of {@code value} with every {@code @Encrypted} field below it encrypted or decrypted. */
    private Object convert(Object value, boolean encrypt) {
        if (value == null) {
            return null;
        }
        if (value instanceof Collection<?> c) {
            Collection<Object> result = c instanceof SortedSet<?> s ? new TreeSet<>(cast(s.comparator()))
                    : c instanceof Set<?> ? new LinkedHashSet<>() : new ArrayList<>(c.size());
            for (Object element : c) {
                result.add(convert(element, encrypt));
            }
            return result;
        }
        if (value instanceof Map<?, ?> m) {
            Map<Object, Object> result = m instanceof SortedMap<?, ?> s ? new TreeMap<>(cast(s.comparator()))
                    : new LinkedHashMap<>();
            m.forEach((k, v) -> result.put(k, convert(v, encrypt)));
            return result;
        }
        List<Plan> plan = plan(value.getClass());
        if (plan.isEmpty()) {
            return value;
        }
        Map<Field, Object> replaced = new java.util.HashMap<>();
        for (Plan p : plan) {
            Object v = read(p.field(), value);
            replaced.put(p.field(), !p.encrypted() ? convert(v, encrypt) : v == null ? null
                    : encrypt ? encrypt(p, v) : decrypt(p, v));
        }
        return copy(value, replaced);
    }

    @SuppressWarnings("unchecked")
    private static <T> java.util.Comparator<T> cast(java.util.Comparator<?> comparator) {
        return (java.util.Comparator<T>) comparator;
    }

    private Object encrypt(Plan p, Object value) {
        String tenant = tenants == null ? null : CriptaTenant.current();
        if (tenants != null && tenant == null) {
            throw new CriptaException("No current tenant for " + p.context() + ". Use CriptaTenant.run(...) or a "
                    + "TenantResolver bean.");
        }
        if (p.binary()) {
            return tenant != null ? tenants.encryptBytes(tenant, (byte[]) value, p.context())
                    : fields.encryptBytes((byte[]) value, p.context());
        }
        return tenant != null ? tenants.encrypt(tenant, (String) value, p.context())
                : fields.encrypt((String) value, p.context());
    }

    private Object decrypt(Plan p, Object value) {
        if (p.binary()) {
            byte[] bytes = (byte[]) value;
            return TenantCipher.isTenantValue(bytes) ? requireTenants().decryptBytes(requireTenant(), bytes, p.context())
                    : fields.decryptBytes(bytes, p.context());
        }
        String text = (String) value;
        return TenantCipher.isTenantValue(text) ? requireTenants().decrypt(requireTenant(), text, p.context())
                : fields.decrypt(text, p.context());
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

    private List<Plan> plan(Class<?> type) {
        List<Plan> cached = plans.get(type);
        if (cached != null) {
            return cached;
        }
        List<Plan> result = buildPlan(type, new HashSet<>());
        plans.put(type, result);
        return result;
    }

    private List<Plan> buildPlan(Class<?> type, Set<Class<?>> visiting) {
        if (!walkable(type) || !visiting.add(type)) {
            return List.of();
        }
        List<Plan> result = new ArrayList<>();
        for (Field f : instanceFields(type)) {
            Encrypted a = f.getAnnotation(Encrypted.class);
            if (a != null) {
                if (f.getType() != String.class && f.getType() != byte[].class) {
                    throw new CriptaException("@Encrypted (Spring Data JDBC) supports String and byte[] only: "
                            + type.getName() + "." + f.getName() + ". Store other types as text, see the docs.");
                }
                String context = a.context().isBlank() ? f.getDeclaringClass().getSimpleName() + "." + f.getName()
                        : a.context();
                result.add(new Plan(f, context, f.getType() == byte[].class, true));
            } else if (holdsEncrypted(f.getGenericType(), visiting)) {
                result.add(new Plan(f, null, false, false));
            }
        }
        visiting.remove(type);
        return List.copyOf(result);
    }

    /** Whether values of this declared type can hold {@code @Encrypted} fields: user classes, or collections of them. */
    private boolean holdsEncrypted(Type type, Set<Class<?>> visiting) {
        if (type instanceof ParameterizedType p && p.getRawType() instanceof Class<?> raw) {
            if (Collection.class.isAssignableFrom(raw)) {
                return holdsEncrypted(p.getActualTypeArguments()[0], visiting);
            }
            if (Map.class.isAssignableFrom(raw)) {
                return holdsEncrypted(p.getActualTypeArguments()[1], visiting);
            }
            return holdsEncrypted(raw, visiting);
        }
        return type instanceof Class<?> c && !buildPlan(c, visiting).isEmpty();
    }

    private static boolean walkable(Class<?> type) {
        String name = type.getName();
        return !type.isPrimitive() && !type.isArray() && !type.isEnum() && !type.isInterface()
                && !name.startsWith("java.") && !name.startsWith("javax.") && !name.startsWith("jdk.");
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
