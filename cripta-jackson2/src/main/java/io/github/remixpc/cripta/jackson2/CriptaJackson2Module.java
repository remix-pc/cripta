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
    /** Prefix of every JSON context; the same as {@code CriptaJacksonModule.CONTEXT_PREFIX} in cripta-jackson. */
    public static final String CONTEXT_PREFIX = "json:";

    private final transient FieldCipher cipher;
    private final boolean acceptLegacyContext;

    public CriptaJackson2Module(FieldCipher cipher) {
        this(cipher, false);
    }

    /**
     * @param acceptLegacyContext also read values written before 1.3, whose context had no {@code json:} prefix.
     *                            For migrating stored JSON only: while on, database column values are accepted too.
     */
    public CriptaJackson2Module(FieldCipher cipher, boolean acceptLegacyContext) {
        super("cripta-jackson2");
        this.cipher = cipher;
        this.acceptLegacyContext = acceptLegacyContext;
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
                        ? new DecryptingDeserializer(cipher, null, null, acceptLegacyContext) : null;
            }
        });
    }

    /** The context values of this property are bound to: {@code json:} + the annotation's or the default one. */
    static String context(BeanProperty property) {
        return CONTEXT_PREFIX + legacyContext(property);
    }

    /** The context before 1.3: {@code SimpleClassName.property}, as for database columns. */
    static String legacyContext(BeanProperty property) {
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
            try {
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
            } catch (Exception ignored) {
                throw new CriptaException("CRIPTA-1003: Cannot encode protected property");
            }
        }
    }

    private static final class DecryptingDeserializer extends JsonDeserializer<Object> implements ContextualDeserializer {
        private final FieldCipher cipher;
        private final String context;
        private final JavaType type;
        private final boolean acceptLegacy;

        DecryptingDeserializer(FieldCipher cipher, String context, JavaType type, boolean acceptLegacy) {
            this.cipher = cipher;
            this.context = context;
            this.type = type;
            this.acceptLegacy = acceptLegacy;
        }

        @Override
        public JsonDeserializer<?> createContextual(DeserializationContext ctxt, BeanProperty property) {
            return property == null ? this
                    : new DecryptingDeserializer(cipher, context(property), property.getType(), acceptLegacy);
        }

        private String decrypt(String stored) {
            try {
                return cipher.decrypt(stored, context);
            } catch (CriptaException e) {
                if (!acceptLegacy) {
                    throw e;
                }
                return cipher.decrypt(stored, context.substring(CONTEXT_PREFIX.length()));
            }
        }

        @Override
        public Object deserialize(JsonParser p, DeserializationContext ctxt) throws IOException {
            if (p.currentToken() != JsonToken.VALUE_STRING || !FieldCipher.isEncrypted(p.getText())) {
                throw InvalidFormatException.from(null, "@JsonEncrypted property must be a cripta-encrypted string", null, type.getRawClass());
            }
            String plain;
            try {
                plain = decrypt(p.getText());
            } catch (CriptaException e) {
                throw InvalidFormatException.from(null, "Invalid protected property", null, type.getRawClass());
            }
            if (type.hasRawClass(String.class)) {
                return plain;
            }
            try {
                try (JsonParser inner = p.getCodec().getFactory().createParser(plain)) {
                    inner.setCodec(p.getCodec());
                    inner.nextToken();
                    return ctxt.readValue(inner, type);
                }
            } catch (Exception ignored) {
                // Conversion exceptions can retain decrypted input in nested causes.
                throw InvalidFormatException.from(null, "CRIPTA-1004: Cannot decode protected property",
                        null, type.getRawClass());
            }
        }
    }
}
