package io.github.remixpc.cripta.hibernate;

import io.github.remixpc.cripta.CriptaException;
import jakarta.persistence.EmbeddedId;
import jakarta.persistence.Id;

import java.lang.reflect.Field;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;

/** Computes and checks {@link RowTag} fields. */
public final class RowTags {
    record Binding(String entity, Field tag, Field id, List<Field> covered, List<Codec> codecs, RowTag annotation) {
    }

    private static final Map<Class<?>, Optional<Binding>> BINDINGS = new ConcurrentHashMap<>();

    private RowTags() {
    }

    /** Recomputes the row tag from the entity's current values. Call it before saving to tag an old row. */
    public static void refresh(Object entity) {
        binding(entity.getClass()).ifPresent(b -> {
            Object id = get(b.id(), entity);
            if (id == null) {
                throw new CriptaException("@RowTag on " + b.entity() + " needs the id before the insert. "
                        + "Use @GeneratedValue with SEQUENCE or UUID, or an assigned id, not IDENTITY.");
            }
            set(b.tag(), entity, CriptaRegistry.rowTagger().tag(b.entity(), id, values(b, entity)));
        });
    }

    /** Checks the row tag of a loaded entity. */
    static void verify(Object entity) {
        binding(entity.getClass()).ifPresent(b -> {
            String tag = (String) get(b.tag(), entity);
            if (tag == null && b.annotation().allowMissing()) {
                return;
            }
            Object id = get(b.id(), entity);
            if (!CriptaRegistry.rowTagger().verify(tag, b.entity(), id, values(b, entity))) {
                throw new RowTamperedException(b.entity(), id);
            }
        });
    }

    static boolean hasRowTag(Class<?> type) {
        return binding(type).isPresent();
    }

    private static List<byte[]> values(Binding b, Object entity) {
        List<byte[]> values = new ArrayList<>(b.covered().size());
        for (int i = 0; i < b.covered().size(); i++) {
            Object value = get(b.covered().get(i), entity);
            Codec codec = b.codecs().get(i);
            values.add(value == null ? null
                    : codec == Codec.BYTES ? (byte[]) value
                    : codec.toText(value).getBytes(StandardCharsets.UTF_8));
        }
        return values;
    }

    private static Optional<Binding> binding(Class<?> type) {
        return BINDINGS.computeIfAbsent(type, RowTags::scan);
    }

    private static Optional<Binding> scan(Class<?> type) {
        Field tag = null;
        Field id = null;
        List<Field> encrypted = new ArrayList<>();
        List<Field> all = new ArrayList<>();
        for (Class<?> c = type; c != null && c != Object.class; c = c.getSuperclass()) {
            for (Field f : c.getDeclaredFields()) {
                all.add(f);
                if (f.isAnnotationPresent(RowTag.class)) {
                    if (tag != null) {
                        throw new CriptaException(type.getName() + " has more than one @RowTag field");
                    }
                    tag = f;
                }
                if (f.isAnnotationPresent(Id.class)) {
                    id = f;
                }
                if (f.isAnnotationPresent(EmbeddedId.class)) {
                    throw new CriptaException("@RowTag does not support @EmbeddedId (" + type.getName() + ")");
                }
                if (f.isAnnotationPresent(Encrypted.class)) {
                    encrypted.add(f);
                }
            }
        }
        if (tag == null) {
            return Optional.empty();
        }
        if (tag.getType() != String.class) {
            throw new CriptaException("@RowTag field " + type.getName() + "." + tag.getName() + " must be a String");
        }
        if (id == null) {
            throw new CriptaException("@RowTag on " + type.getName() + " needs a field annotated with @Id");
        }
        RowTag annotation = tag.getAnnotation(RowTag.class);
        List<Field> covered = new ArrayList<>();
        if (annotation.covers().length == 0) {
            covered.addAll(encrypted);
        } else {
            for (String name : annotation.covers()) {
                covered.add(all.stream().filter(f -> f.getName().equals(name)).findFirst()
                        .orElseThrow(() -> new CriptaException("@RowTag(covers = \"" + name + "\"): no such field on "
                                + type.getName())));
            }
        }
        if (covered.isEmpty()) {
            throw new CriptaException("@RowTag on " + type.getName() + " covers no fields");
        }
        covered.sort((a, b) -> a.getName().compareTo(b.getName()));
        List<Codec> codecs = new ArrayList<>();
        for (Field f : covered) {
            Codec codec = Codec.forTypeName(f.getType().getName());
            if (codec == null) {
                throw new CriptaException("@RowTag cannot cover " + type.getName() + "." + f.getName() + " of type "
                        + f.getType().getName() + "; supported: " + Arrays.toString(Codec.values()));
            }
            codecs.add(codec);
            f.setAccessible(true);
        }
        tag.setAccessible(true);
        id.setAccessible(true);
        return Optional.of(new Binding(EncryptedType.simpleName(type.getName()), tag, id, List.copyOf(covered),
                List.copyOf(codecs), annotation));
    }

    private static Object get(Field f, Object entity) {
        try {
            return f.get(entity);
        } catch (IllegalAccessException e) {
            throw new CriptaException("Cannot read " + f.getName(), e);
        }
    }

    private static void set(Field f, Object entity, Object value) {
        try {
            f.set(entity, value);
        } catch (IllegalAccessException e) {
            throw new CriptaException("Cannot write " + f.getName(), e);
        }
    }
}
