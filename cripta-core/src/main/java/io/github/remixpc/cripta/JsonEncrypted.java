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
@Target({ElementType.FIELD, ElementType.METHOD, ElementType.PARAMETER, ElementType.RECORD_COMPONENT, ElementType.ANNOTATION_TYPE})
@Retention(RetentionPolicy.RUNTIME)
@com.fasterxml.jackson.annotation.JacksonAnnotationsInside
@com.fasterxml.jackson.databind.annotation.JsonSerialize(using = JsonEncrypted.Writer2.class)
@com.fasterxml.jackson.databind.annotation.JsonDeserialize(using = JsonEncrypted.Reader2.class)
@tools.jackson.databind.annotation.JsonSerialize(using = JsonEncrypted.Writer3.class)
@tools.jackson.databind.annotation.JsonDeserialize(using = JsonEncrypted.Reader3.class)
public @interface JsonEncrypted {
    /** Context bound to the value. Default: {@code "SimpleClassName.property"}. */
    String context() default "";

    /** Reject use without the matching Cripta introspector. */
    final class Writer2 extends com.fasterxml.jackson.databind.JsonSerializer<Object> {
        @Override
        public void serialize(Object value, com.fasterxml.jackson.core.JsonGenerator generator,
                              com.fasterxml.jackson.databind.SerializerProvider context) {
            throw new CriptaException("Missing Cripta JSON module");
        }
    }

    /** Reject use without the matching Cripta introspector. */
    final class Reader2 extends com.fasterxml.jackson.databind.JsonDeserializer<Object> {
        @Override
        public Object deserialize(com.fasterxml.jackson.core.JsonParser parser,
                                  com.fasterxml.jackson.databind.DeserializationContext context) {
            throw new CriptaException("Missing Cripta JSON module");
        }
    }

    /** Reject use without the matching Cripta introspector. */
    final class Writer3 extends tools.jackson.databind.ValueSerializer<Object> {
        @Override
        public void serialize(Object value, tools.jackson.core.JsonGenerator generator,
                              tools.jackson.databind.SerializationContext context) {
            throw new CriptaException("Missing Cripta JSON module");
        }
    }

    /** Reject use without the matching Cripta introspector. */
    final class Reader3 extends tools.jackson.databind.ValueDeserializer<Object> {
        @Override
        public Object deserialize(tools.jackson.core.JsonParser parser,
                                  tools.jackson.databind.DeserializationContext context) {
            throw new CriptaException("Missing Cripta JSON module");
        }
    }
}
