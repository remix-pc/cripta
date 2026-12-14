package io.github.remixpc.cripta.hibernate;

import io.github.remixpc.cripta.CriptaException;
import io.github.remixpc.cripta.SearchKind;

import java.lang.reflect.Field;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;

/** Computes the tokens of {@link SearchIndex} fields, for writes and for queries. */
@io.github.remixpc.cripta.Experimental
public final class SearchIndexes {
    record Binding(Field index, Field source, SearchIndex annotation, String name) {
    }

    private static final Map<Class<?>, List<Binding>> BINDINGS = new ConcurrentHashMap<>();

    private SearchIndexes() {
    }

    /**
     * {@code LIKE} patterns for a query: a row matches if its index column is {@code like} every pattern.
     * <pre>{@code
     * where c.nomeSearch like :p0 and c.nomeSearch like :p1
     * }</pre>
     */
    public static List<String> likePatterns(Class<?> entityClass, String indexField, String query) {
        Binding b = binding(entityClass, indexField);
        SearchIndex a = b.annotation();
        return CriptaRegistry.blindIndexer().searchTerms(b.name(), query, a.kind(), a.normalize(), a.minLength(),
                a.maxLength(), a.bytes()).stream().map(t -> "% " + t + " %").toList();
    }

    /**
     * Whether a decrypted value really matches the query, to drop the false positives of a token search:
     * starts with the query (PREFIX), contains every word (WORDS) or has a word starting with each query word.
     */
    public static boolean matches(Class<?> entityClass, String indexField, String value, String query) {
        if (value == null) {
            return false;
        }
        SearchIndex a = binding(entityClass, indexField).annotation();
        String v = a.normalize().apply(value);
        String q = a.normalize().apply(query);
        if (a.kind() == SearchKind.PREFIX) {
            return v.startsWith(q);
        }
        List<String> words = words(v);
        return words(q).stream().allMatch(w -> a.kind() == SearchKind.WORDS ? words.contains(w)
                : words.stream().anyMatch(x -> x.startsWith(w)));
    }

    /** The search index computed from {@code sourceField} with the given kinds, if any. */
    public static Optional<String> indexFieldFor(Class<?> entityClass, String sourceField, SearchKind... kinds) {
        List<SearchKind> wanted = Arrays.asList(kinds);
        return bindings(entityClass).stream()
                .filter(b -> b.source().getName().equals(sourceField) && wanted.contains(b.annotation().kind()))
                .map(b -> b.index().getName()).findFirst();
    }

    static void refresh(Object entity) {
        for (Binding b : bindings(entity.getClass())) {
            try {
                Object source = b.source().get(entity);
                if (source != null && !(source instanceof String)) {
                    throw new CriptaException("@SearchIndex source " + b.source().getName() + " must be a String");
                }
                SearchIndex a = b.annotation();
                b.index().set(entity, CriptaRegistry.blindIndexer().searchTokens(b.name(), (String) source,
                        a.kind(), a.normalize(), a.minLength(), a.maxLength(), a.bytes()));
            } catch (IllegalAccessException e) {
                throw new CriptaException("Cannot access search index fields of " + entity.getClass().getName(), e);
            }
        }
    }

    static boolean hasSearchIndexes(Class<?> entityClass) {
        return !bindings(entityClass).isEmpty();
    }

    private static List<String> words(String v) {
        return Arrays.stream(v.split("[^\\p{L}\\p{N}]+")).filter(w -> !w.isEmpty()).toList();
    }

    private static Binding binding(Class<?> entityClass, String indexField) {
        return bindings(entityClass).stream().filter(b -> b.index().getName().equals(indexField)).findFirst()
                .orElseThrow(() -> new CriptaException("No @SearchIndex field '" + indexField + "' on "
                        + entityClass.getName()));
    }

    static List<Binding> bindings(Class<?> entityClass) {
        return BINDINGS.computeIfAbsent(entityClass, SearchIndexes::scan);
    }

    private static List<Binding> scan(Class<?> entityClass) {
        List<Binding> result = new ArrayList<>();
        for (Class<?> c = entityClass; c != null && c != Object.class; c = c.getSuperclass()) {
            for (Field field : c.getDeclaredFields()) {
                SearchIndex a = field.getAnnotation(SearchIndex.class);
                if (a == null) {
                    continue;
                }
                if (field.getType() != String.class) {
                    throw new CriptaException("@SearchIndex field " + c.getName() + "." + field.getName()
                            + " must be a String");
                }
                Field source = BlindIndexes.findField(entityClass, a.of());
                field.setAccessible(true);
                source.setAccessible(true);
                String name = a.name().isBlank() ? EncryptedType.simpleName(c.getName()) + "." + a.of() : a.name();
                result.add(new Binding(field, source, a, name));
            }
        }
        return List.copyOf(result);
    }
}
