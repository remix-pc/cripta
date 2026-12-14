package io.github.remixpc.cripta.jdbc;

import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;

/**
 * Encrypts a {@code String} or {@code byte[]} field of a Spring Data JDBC entity: ciphertext in the database,
 * plaintext in the application. Same format as the JPA {@code @Encrypted}, so both can read the same columns.
 *
 * <ul>
 *   <li>Also in embedded objects and child entities. Only {@code String} and {@code byte[]}: Spring Data JDBC converts columns to field types before cripta sees them.</li>
 *   <li>Randomized only: derived queries such as {@code findByCpf(x)} cannot match encrypted columns.</li>
 *   <li>With tenant keys ({@code cripta.tenants.enabled}), values use the tenant from {@code CriptaTenant}.</li>
 * </ul>
 */
@Retention(RetentionPolicy.RUNTIME)
@Target(ElementType.FIELD)
public @interface Encrypted {
    /** Context bound to the value. Defaults to {@code "SimpleClassName.field"}, like the JPA annotation. */
    String context() default "";
}
