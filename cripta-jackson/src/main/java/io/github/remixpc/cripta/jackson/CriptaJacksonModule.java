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

    /**
     * Prefix of every JSON context, so a value from an {@code @Encrypted} column ({@code Entity.field}) is not
     * accepted by a DTO property of the same name ({@code Dto.field}). Shared with {@code cripta-jackson2}.
     */
    public static final String CONTEXT_PREFIX = "json:";

    private final transient FieldCipher cipher;
    private final boolean acceptLegacyContext;

    public CriptaJacksonModule(FieldCipher cipher) {
        this(cipher, false);
    }

    /**
     * @param acceptLegacyContext also read values written before 1.3, whose context had no {@code json:} prefix.
     *                            For migrating stored JSON only: while on, database column values are accepted too.
     */
    public CriptaJacksonModule(FieldCipher cipher, boolean acceptLegacyContext) {
        super("cripta");
        this.cipher = cipher;
        this.acceptLegacyContext = acceptLegacyContext;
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
            try {
                String plain = value instanceof String s ? s : ctxt.valueToTree(value).toString();
                gen.writeString(cipher.encrypt(plain, context));
            } catch (Exception ignored) {
                throw new CriptaException("CRIPTA-1003: Cannot encode protected property");
            }
        }
    }

    private static final class DecryptingDeserializer extends ValueDeserializer<Object> {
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
        public ValueDeserializer<?> createContextual(DeserializationContext ctxt, BeanProperty property) {
            return property == null ? this
                    : new DecryptingDeserializer(cipher, context(property), property.getType(), acceptLegacy);
        }

        @Override
        public Object deserialize(JsonParser p, DeserializationContext ctxt) throws JacksonException {
            if (p.currentToken() != JsonToken.VALUE_STRING || !FieldCipher.isEncrypted(p.getString())) {
                // Never echo the value: it may be plaintext that should have been encrypted.
                throw InvalidFormatException.from(null, "@JsonEncrypted property must be a cripta-encrypted string", null, type.getRawClass());
            }
            String plain;
            try {
                plain = decrypt(p.getString());
            } catch (CriptaException e) {
                throw InvalidFormatException.from(null, "Invalid protected property", null, type.getRawClass());
            }
            if (type.hasRawClass(String.class)) {
                return plain;
            }
            try {
                JsonNode tree = PLAIN_READER.readTree(plain);
                return ctxt.readTreeAsValue(tree, type);
            } catch (Exception ignored) {
                // Conversion exceptions can retain decrypted input in nested causes.
                throw InvalidFormatException.from(null, "CRIPTA-1004: Cannot decode protected property",
                        null, type.getRawClass());
            }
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
    }
}
