package io.github.remixpc.cripta.hibernate;

import java.math.BigDecimal;
import java.time.Instant;
import java.time.LocalDate;
import java.time.LocalDateTime;
import java.util.function.Function;

/** Converts supported Java types to and from the text that gets encrypted. */
enum Codec {
    STRING(String.class, v -> (String) v, s -> s, "java.lang.String"),
    BYTES(byte[].class, null, null, "byte[]", "[B"),
    LOCAL_DATE(LocalDate.class, Object::toString, LocalDate::parse, "java.time.LocalDate"),
    LOCAL_DATE_TIME(LocalDateTime.class, Object::toString, LocalDateTime::parse, "java.time.LocalDateTime"),
    INSTANT(Instant.class, Object::toString, Instant::parse, "java.time.Instant"),
    INTEGER(Integer.class, Object::toString, Integer::valueOf, "java.lang.Integer", "int"),
    LONG(Long.class, Object::toString, Long::valueOf, "java.lang.Long", "long"),
    BIG_DECIMAL(BigDecimal.class, v -> ((BigDecimal) v).toPlainString(), BigDecimal::new, "java.math.BigDecimal");

    final Class<?> javaClass;
    private final Function<Object, String> toText;
    private final Function<String, Object> fromText;
    private final String[] typeNames;

    Codec(Class<?> javaClass, Function<Object, String> toText, Function<String, Object> fromText,
          String... typeNames) {
        this.javaClass = javaClass;
        this.toText = toText;
        this.fromText = fromText;
        this.typeNames = typeNames;
    }

    static Codec forTypeName(String typeName) {
        for (Codec codec : values()) {
            for (String name : codec.typeNames) {
                if (name.equals(typeName)) {
                    return codec;
                }
            }
        }
        return null;
    }

    String toText(Object value) {
        return value == null ? null : toText.apply(value);
    }

    Object fromText(String text) {
        try {
            return text == null ? null : fromText.apply(text);
        } catch (RuntimeException ignored) {
            throw new io.github.remixpc.cripta.CriptaException("Cannot decode protected field");
        }
    }
}
