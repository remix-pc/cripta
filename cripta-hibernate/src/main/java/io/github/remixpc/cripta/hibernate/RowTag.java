package io.github.remixpc.cripta.hibernate;

import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;

/**
 * Marks a {@code String} field (length 43) that holds an HMAC binding the entity's encrypted fields to its id.
 * Loading a row whose values were swapped with another row, or changed outside the application, throws
 * {@link RowTamperedException}.
 *
 * <pre>
 * &#64;Entity &#64;EntityListeners(CriptaListener.class)
 * class Paciente {
 *   &#64;Id &#64;GeneratedValue Long id;          // SEQUENCE or UUID: the id must exist before the insert
 *   &#64;Encrypted String diagnostico;
 *   &#64;RowTag &#64;Column(length = 43) String rowTag;
 * }
 * </pre>
 * Needs the MAC keyset and {@link CriptaListener}. IDENTITY ids are not supported, because the id is only known
 * after the insert.
 */
@Target(ElementType.FIELD)
@Retention(RetentionPolicy.RUNTIME)
public @interface RowTag {
    /** Fields covered by the tag. Default: every {@link Encrypted} field of the entity. */
    String[] covers() default {};

    /**
     * Accept rows with no tag yet, to adopt row tags on a table with data. Rows get a tag on their next update, or
     * call {@link RowTags#refresh(Object)} and save. Turn it off once every row is tagged: while it is on, deleting a
     * tag disables the check for that row.
     */
    boolean allowMissing() default false;
}
