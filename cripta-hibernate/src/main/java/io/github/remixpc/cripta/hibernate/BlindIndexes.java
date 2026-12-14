package io.github.remixpc.cripta.hibernate;

import io.github.remixpc.cripta.CriptaException;

import java.lang.reflect.Field;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/** Computes blind indexes from the {@link BlindIndex} declarations of an entity, for writes and for lookups. */
public final class BlindIndexes {
    record Binding(Field index, Field source, BlindIndex annotation, String name) {
    }

    private static final Map<Class<?>, List<Binding>> BINDINGS = new ConcurrentHashMap<>();

    private BlindIndexes() {
    }

    /**
     * The value to search for: {@code repo.findByEmailBidx(BlindIndexes.of(Cliente.class, "emailBidx", input))}.
     *
     * @param indexField name of the field annotated with {@link BlindIndex}
     */
    public static String of(Class<?> entityClass, String indexField, String value) {
        for (Binding binding : bindings(entityClass)) {
            if (binding.index().getName().equals(indexField)) {
                return compute(binding, value);
            }
        }
        throw new CriptaException("No @BlindIndex field '" + indexField + "' on " + entityClass.getName());
    }

    /**
     * The {@link BlindIndex} field computed from {@code sourceField}, if any. Used to turn {@code findByEmail(x)}
     * into a lookup on the index.
     */
    @io.github.remixpc.cripta.Internal
    public static java.util.Optional<String> indexFieldFor(Class<?> entityClass, String sourceField) {
        List<Binding> matches = bindings(entityClass).stream()
                .filter(b -> b.source().getName().equals(sourceField)).toList();
        if (matches.size() > 1) {
            throw new CriptaException(entityClass.getName() + "." + sourceField + " has more than one @BlindIndex; "
                    + "query the index field you want with BlindIndexes.of(...)");
        }
        return matches.stream().findFirst().map(b -> b.index().getName());
    }

    /** Recomputes every blind index of the entity from its current values. */
    static void refresh(Object entity) {
        for (Binding binding : bindings(entity.getClass())) {
            try {
                Object source = binding.source().get(entity);
                if (source != null && !(source instanceof String)) {
                    throw new CriptaException("@BlindIndex source " + binding.source().getName() + " must be a String");
                }
                binding.index().set(entity, compute(binding, (String) source));
            } catch (IllegalAccessException e) {
                throw new CriptaException("Cannot access blind index fields of " + entity.getClass().getName(), e);
            }
        }
    }

    static boolean hasBlindIndexes(Class<?> entityClass) {
        return !bindings(entityClass).isEmpty();
    }

    private static String compute(Binding binding, String value) {
        return CriptaRegistry.blindIndexer().index(binding.name(), value, binding.annotation().normalize(),
                binding.annotation().bytes());
    }

    static List<Binding> bindings(Class<?> entityClass) {
        return BINDINGS.computeIfAbsent(entityClass, BlindIndexes::scan);
    }

    private static List<Binding> scan(Class<?> entityClass) {
        List<Binding> result = new ArrayList<>();
        for (Class<?> c = entityClass; c != null && c != Object.class; c = c.getSuperclass()) {
            for (Field field : c.getDeclaredFields()) {
                BlindIndex annotation = field.getAnnotation(BlindIndex.class);
                if (annotation == null) {
                    continue;
                }
                if (field.getType() != String.class) {
                    throw new CriptaException("@BlindIndex field " + c.getName() + "." + field.getName()
                            + " must be a String");
                }
                Field source = findField(entityClass, annotation.of());
                field.setAccessible(true);
                source.setAccessible(true);
                String name = annotation.name().isBlank()
                        ? EncryptedType.simpleName(c.getName()) + "." + annotation.of()
                        : annotation.name();
                result.add(new Binding(field, source, annotation, name));
            }
        }
        return List.copyOf(result);
    }

    static Field findField(Class<?> type, String name) {
        for (Class<?> c = type; c != null && c != Object.class; c = c.getSuperclass()) {
            try {
                return c.getDeclaredField(name);
            } catch (NoSuchFieldException ignored) {
                // look in the superclass
            }
        }
        throw new CriptaException("@BlindIndex(of = \"" + name + "\"): no such field on " + type.getName());
    }
}
