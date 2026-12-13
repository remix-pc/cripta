package io.github.remixpc.cripta.hibernate;

import io.github.remixpc.cripta.BlindIndexer;
import io.github.remixpc.cripta.Normalize;

import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;

/**
 * Marks a {@code String} field that holds the blind index of another (usually {@code @Encrypted}) field.
 * {@link BlindIndexListener} fills it on persist and update; the entity must declare the listener.
 *
 * <pre>{@code
 * @Entity @EntityListeners(BlindIndexListener.class)
 * class Cliente {
 *   @Encrypted private String email;
 *
 *   @BlindIndex(of = "email", normalize = Normalize.LOWER_TRIM)
 *   @Column(length = 64) private String emailBidx;
 * }
 *
 * repo.findByEmailBidx(BlindIndexes.of(Cliente.class, "emailBidx", "Maria@X.com"));
 * }</pre>
 */
@Retention(RetentionPolicy.RUNTIME)
@Target(ElementType.FIELD)
public @interface BlindIndex {
    /** Name of the field (in the same entity) whose value is indexed. */
    String of();

    /** Normalization applied before hashing, also applied to lookups. */
    Normalize normalize() default Normalize.NONE;

    /** Output size in bytes (8 to 32). Smaller leaks less but returns false positives to filter after loading. */
    int bytes() default BlindIndexer.DEFAULT_BYTES;

    /**
     * Index name, which separates the HMAC domain of each index. Defaults to {@code "SimpleEntityName.of"}.
     * Set it explicitly to keep existing indexes valid after renaming the class or the field.
     */
    String name() default "";
}
