package io.github.remixpc.cripta.hibernate;

import org.hibernate.annotations.Type;

import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;

/**
 * Stores the attribute encrypted with AES-256-GCM (randomized, authenticated). Works on {@code String} and
 * {@code byte[]} attributes.
 *
 * <pre>{@code
 * @Encrypted
 * @Column(length = 512)
 * private String cpf;
 * }</pre>
 *
 * <p>The value is bound to a context, {@code "Entity.field"} by default, so a value copied into another column
 * does not decrypt. Encrypted attributes cannot be used in {@code where} clauses: every encryption is different.
 *
 * <p>Text columns grow: plan for about {@code 4/3 * (plaintext bytes + 33) + 8} characters.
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
}
