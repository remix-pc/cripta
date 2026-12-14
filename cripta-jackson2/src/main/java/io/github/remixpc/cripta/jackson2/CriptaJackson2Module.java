package io.github.remixpc.cripta.jackson2;

import com.fasterxml.jackson.core.JsonGenerator;
import com.fasterxml.jackson.core.JsonParser;
import com.fasterxml.jackson.core.JsonToken;
import com.fasterxml.jackson.databind.BeanProperty;
import com.fasterxml.jackson.databind.DeserializationContext;
import com.fasterxml.jackson.databind.JavaType;
import com.fasterxml.jackson.databind.JsonDeserializer;
import com.fasterxml.jackson.databind.JsonSerializer;
import com.fasterxml.jackson.databind.SerializerProvider;
import com.fasterxml.jackson.databind.deser.ContextualDeserializer;
import com.fasterxml.jackson.databind.exc.InvalidFormatException;
import com.fasterxml.jackson.databind.introspect.Annotated;
import com.fasterxml.jackson.databind.introspect.AnnotatedMember;
import com.fasterxml.jackson.databind.introspect.NopAnnotationIntrospector;
import com.fasterxml.jackson.databind.module.SimpleModule;
import com.fasterxml.jackson.databind.ser.ContextualSerializer;
import io.github.remixpc.cripta.CriptaException;
import io.github.remixpc.cripta.FieldCipher;
import io.github.remixpc.cripta.JsonEncrypted;

import java.io.IOException;
import java.io.StringWriter;

/**
 * Jackson 2 module for {@link JsonEncrypted}, with the same format as the Jackson 3 module in {@code cripta-jackson}:
 * a message written by one can be read by the other. {@code objectMapper.registerModule(new CriptaJackson2Module(cipher))}.
 */
public final class CriptaJackson2Module extends SimpleModule {
    private final transient FieldCipher cipher;

    public CriptaJackson2Module(FieldCipher cipher) {
        super("cripta-jackson2");
        this.cipher = cipher;
    }

    @Override
    public void setupModule(SetupContext context) {
        super.setupModule(context);
        context.insertAnnotationIntrospector(new NopAnnotationIntrospector() {
            @Override
            public Object findSerializer(Annotated a) {
                return a instanceof AnnotatedMember && a.hasAnnotation(JsonEncrypted.class)
                        ? new EncryptingSerializer(cipher, null) : null;
            }

            @Override
            public Object findDeserializer(Annotated a) {
                return a instanceof AnnotatedMember && a.hasAnnotation(JsonEncrypted.class)
                        ? new DecryptingDeserializer(cipher, null, null) : null;
            }
        });
    }

    static String context(BeanProperty property) {
        JsonEncrypted annotation = property.getAnnotation(JsonEncrypted.class);
        if (annotation != null && !annotation.context().isBlank()) {
            return annotation.context();
        }
        return property.getMember().getDeclaringClass().getSimpleName() + "." + property.getName();
    }

    private static final class EncryptingSerializer extends JsonSerializer<Object> implements ContextualSerializer {
        private final FieldCipher cipher;
        private final String context;

        EncryptingSerializer(FieldCipher cipher, String context) {
            this.cipher = cipher;
            this.context = context;
        }

        @Override
        public JsonSerializer<?> createContextual(SerializerProvider prov, BeanProperty property) {
            return property == null ? this : new EncryptingSerializer(cipher, context(property));
        }

        @Override
        public void serialize(Object value, JsonGenerator gen, SerializerProvider provider) throws IOException {
            if (context == null) {
                throw new CriptaException("@JsonEncrypted needs a property");
            }
            String plain;
            if (value instanceof String s) {
                plain = s;
            } else {
                StringWriter json = new StringWriter();
                try (JsonGenerator inner = gen.getCodec().getFactory().createGenerator(json)) {
                    provider.defaultSerializeValue(value, inner);
                }
                plain = json.toString();
            }
            gen.writeString(cipher.encrypt(plain, context));
        }
    }

    private static final class DecryptingDeserializer extends JsonDeserializer<Object> implements ContextualDeserializer {
        private final FieldCipher cipher;
        private final String context;
        private final JavaType type;

        DecryptingDeserializer(FieldCipher cipher, String context, JavaType type) {
            this.cipher = cipher;
            this.context = context;
            this.type = type;
        }

        @Override
        public JsonDeserializer<?> createContextual(DeserializationContext ctxt, BeanProperty property) {
            return property == null ? this : new DecryptingDeserializer(cipher, context(property), property.getType());
        }

        @Override
        public Object deserialize(JsonParser p, DeserializationContext ctxt) throws IOException {
            if (p.currentToken() != JsonToken.VALUE_STRING || !FieldCipher.isEncrypted(p.getText())) {
                throw InvalidFormatException.from(p, "@JsonEncrypted property '" + context
                        + "' must be a cripta-encrypted string", null, type.getRawClass());
            }
            String plain;
            try {
                plain = cipher.decrypt(p.getText(), context);
            } catch (CriptaException e) {
                throw InvalidFormatException.from(p, e.getMessage(), null, type.getRawClass());
            }
            if (type.hasRawClass(String.class)) {
                return plain;
            }
            try (JsonParser inner = p.getCodec().getFactory().createParser(plain)) {
                inner.setCodec(p.getCodec());
                inner.nextToken();
                return ctxt.readValue(inner, type);
            }
        }
    }
}
