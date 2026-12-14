package io.github.remixpc.cripta.jackson;

import io.github.remixpc.cripta.CriptaException;
import io.github.remixpc.cripta.FieldCipher;
import io.github.remixpc.cripta.JsonEncrypted;
import tools.jackson.core.JacksonException;
import tools.jackson.core.JsonGenerator;
import tools.jackson.core.JsonParser;
import tools.jackson.core.JsonToken;
import tools.jackson.databind.BeanProperty;
import tools.jackson.databind.DeserializationContext;
import tools.jackson.databind.DeserializationFeature;
import tools.jackson.databind.JavaType;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.SerializationContext;
import tools.jackson.databind.ValueDeserializer;
import tools.jackson.databind.ValueSerializer;
import tools.jackson.databind.cfg.JsonNodeFeature;
import tools.jackson.databind.cfg.MapperConfig;
import tools.jackson.databind.exc.InvalidFormatException;
import tools.jackson.databind.introspect.Annotated;
import tools.jackson.databind.introspect.AnnotatedMember;
import tools.jackson.databind.introspect.NopAnnotationIntrospector;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.module.SimpleModule;

/**
 * Jackson 3 module for {@link JsonEncrypted}: {@code JsonMapper.builder().addModule(new CriptaJacksonModule(cipher))}.
 * The Spring Boot starter registers it automatically.
 */
public final class CriptaJacksonModule extends SimpleModule {
    /** Parses decrypted JSON exactly: BigDecimal keeps its scale. Binding then uses the caller's mapper settings. */
    private static final JsonMapper PLAIN_READER = JsonMapper.builder()
            .enable(DeserializationFeature.USE_BIG_DECIMAL_FOR_FLOATS)
            .disable(JsonNodeFeature.STRIP_TRAILING_BIGDECIMAL_ZEROES)
            .build();

    private final transient FieldCipher cipher;

    public CriptaJacksonModule(FieldCipher cipher) {
        super("cripta");
        this.cipher = cipher;
    }

    @Override
    public void setupModule(SetupContext context) {
        super.setupModule(context);
        context.insertAnnotationIntrospector(new NopAnnotationIntrospector() {
            @Override
            public Object findSerializer(MapperConfig<?> config, Annotated a) {
                return a instanceof AnnotatedMember && a.hasAnnotation(JsonEncrypted.class)
                        ? new EncryptingSerializer(cipher, null) : null;
            }

            @Override
            public Object findDeserializer(MapperConfig<?> config, Annotated a) {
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

    private static final class EncryptingSerializer extends ValueSerializer<Object> {
        private final FieldCipher cipher;
        private final String context;

        EncryptingSerializer(FieldCipher cipher, String context) {
            this.cipher = cipher;
            this.context = context;
        }

        @Override
        public ValueSerializer<?> createContextual(SerializationContext ctxt, BeanProperty property) {
            return property == null ? this : new EncryptingSerializer(cipher, context(property));
        }

        @Override
        public void serialize(Object value, JsonGenerator gen, SerializationContext ctxt) throws JacksonException {
            if (context == null) {
                throw new CriptaException("@JsonEncrypted needs a property");
            }
            String plain = value instanceof String s ? s : ctxt.valueToTree(value).toString();
            gen.writeString(cipher.encrypt(plain, context));
        }
    }

    private static final class DecryptingDeserializer extends ValueDeserializer<Object> {
        private final FieldCipher cipher;
        private final String context;
        private final JavaType type;

        DecryptingDeserializer(FieldCipher cipher, String context, JavaType type) {
            this.cipher = cipher;
            this.context = context;
            this.type = type;
        }

        @Override
        public ValueDeserializer<?> createContextual(DeserializationContext ctxt, BeanProperty property) {
            return property == null ? this : new DecryptingDeserializer(cipher, context(property), property.getType());
        }

        @Override
        public Object deserialize(JsonParser p, DeserializationContext ctxt) throws JacksonException {
            if (p.currentToken() != JsonToken.VALUE_STRING || !FieldCipher.isEncrypted(p.getString())) {
                // Never echo the value: it may be plaintext that should have been encrypted.
                throw InvalidFormatException.from(p, "@JsonEncrypted property '" + context
                        + "' must be a cripta-encrypted string", null, type.getRawClass());
            }
            String plain;
            try {
                plain = cipher.decrypt(p.getString(), context);
            } catch (CriptaException e) {
                throw InvalidFormatException.from(p, e.getMessage(), null, type.getRawClass());
            }
            if (type.hasRawClass(String.class)) {
                return plain;
            }
            JsonNode tree = PLAIN_READER.readTree(plain);
            return ctxt.readTreeAsValue(tree, type);
        }
    }
}
