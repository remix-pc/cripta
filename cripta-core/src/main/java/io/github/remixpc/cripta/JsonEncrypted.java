package io.github.remixpc.cripta;

import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;

/**
 * Encrypts a property when it is written as JSON and decrypts it when read, with the {@code CriptaJacksonModule} of {@code cripta-jackson} (Jackson 3) or {@code cripta-jackson2} (Jackson 2).
 * Use it on DTOs, messages (Kafka, queues), cached objects and webhooks; not on JPA entities whose plaintext an API
 * should return (those use {@code @Encrypted} for the database only).
 *
 * <pre>
 * record PedidoMessage(Long id, &#64;JsonEncrypted String cpf, &#64;JsonEncrypted Endereco endereco) {}
 * // {"id":1,"cpf":"cripta1:AQ...","endereco":"cripta1:AU..."}
 * </pre>
 * Strings are encrypted as they are, so the value has the same format as an {@code @Encrypted} column with the same
 * context. Any other type (numbers, dates, objects, lists) is written as JSON first and then encrypted.
 */
@Target({ElementType.FIELD, ElementType.METHOD, ElementType.PARAMETER, ElementType.RECORD_COMPONENT})
@Retention(RetentionPolicy.RUNTIME)
public @interface JsonEncrypted {
    /** Context bound to the value. Default: {@code "SimpleClassName.property"}. */
    String context() default "";
}
