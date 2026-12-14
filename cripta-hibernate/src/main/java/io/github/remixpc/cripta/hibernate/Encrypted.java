package io.github.remixpc.cripta.hibernate;

import org.hibernate.annotations.Type;

import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;

/**
 * Stores the attribute encrypted.
 *
 * <pre>{@code
 * @Encrypted @Column(length = 512)
 * private String cpf;
 *
 * @Encrypted(mode = Mode.DETERMINISTIC) @Column(length = 512, unique = true)
 * private String email;      // where c.email = :email works
 * }</pre>
 *
 * <p>Supported types: {@code String}, {@code byte[]}, {@code LocalDate}, {@code LocalDateTime}, {@code Instant},
 * {@code Integer}/{@code int}, {@code Long}/{@code long}, {@code BigDecimal}. Non-text types are stored as encrypted
 * text, so the column type is always text (or binary for {@code byte[]}).
 *
 * <p>The value is bound to a context, {@code "Entity.field"} by default, so a value copied into another column
 * does not decrypt.
 *
 * <p>Text columns grow: plan for about {@code 4/3 * (plaintext bytes + 33) + 9} characters.
 */
@Type(EncryptedType.class)
@Retention(RetentionPolicy.RUNTIME)
@Target({ElementType.FIELD, ElementType.METHOD})
public @interface Encrypted {
    /**
     * Context bound to the ciphertext. Defaults to {@code "SimpleEntityName.attribute"}.
     * Set it explicitly to keep old data readable after renaming the class or the field.
     */
    String context() default "";

    /** Randomized by default. {@link Mode#DETERMINISTIC} allows {@code =} queries and unique constraints. */
    Mode mode() default Mode.RANDOMIZED;

    /** Randomized (default, not searchable) or deterministic (equal values give equal ciphertext). */
    enum Mode {
        /** AES-256-GCM, a fresh random IV per write. Not searchable. The safe default. */
        RANDOMIZED,
        /**
         * AES-256-SIV: equal values give equal ciphertexts, so {@code where field = :value} and unique constraints
         * work. Reveals which rows are equal. Exact match only (use {@link BlindIndex} for normalized search).
         * Not available for {@code byte[]}.
         */
        DETERMINISTIC
    }
}
