package io.github.remixpc.cripta.hibernate;

import io.github.remixpc.cripta.CriptaException;

import java.lang.reflect.Type;

/**
 * Turns complex {@code @Encrypted} values (records, objects, lists, maps) into JSON and back. Uses Jackson 3 if it is
 * on the classpath, else Jackson 2. The Spring Boot starter registers the application's own mapper.
 */
@io.github.remixpc.cripta.Internal
public interface JsonSupport {
    String write(Object value);

    Object read(String json, Type type);

    /** Jackson 3 ({@code tools.jackson.databind.json.JsonMapper}) or Jackson 2 ({@code ObjectMapper}). */
    static JsonSupport of(Object mapper) {
        if (mapper.getClass().getName().startsWith("tools.jackson.")) {
            return adapter("Jackson3Json", mapper);
        }
        if (mapper.getClass().getName().startsWith("com.fasterxml.jackson.")) {
            return adapter("Jackson2Json", mapper);
        }
        throw new CriptaException("Unsupported JSON mapper " + mapper.getClass().getName());
    }

    static JsonSupport detect() {
        if (present("tools.jackson.databind.json.JsonMapper")) {
            return adapter("Jackson3Json", null);
        }
        if (present("com.fasterxml.jackson.databind.ObjectMapper")) {
            return adapter("Jackson2Json", null);
        }
        throw new CriptaException("@Encrypted on complex types needs Jackson (3 or 2) on the classpath");
    }

    /**
     * Creates an adapter by name, so that a native image links only the Jackson that is present (Quarkus registers
     * them for reflection). A null mapper means the adapter's default mapper.
     */
    private static JsonSupport adapter(String name, Object mapper) {
        try {
            return (JsonSupport) Class.forName(JsonSupport.class.getName() + "$" + name)
                    .getDeclaredConstructor(Object.class).newInstance(mapper);
        } catch (ReflectiveOperationException e) {
            throw new CriptaException("Could not set up JSON support (" + name + ")", e);
        }
    }

    private static boolean present(String className) {
        try {
            Class.forName(className, false, JsonSupport.class.getClassLoader());
            return true;
        } catch (ClassNotFoundException e) {
            return false;
        }
    }

    final class Jackson3Json implements JsonSupport {
        private final tools.jackson.databind.ObjectMapper mapper;

        public Jackson3Json(Object mapper) {
            this.mapper = mapper == null ? tools.jackson.databind.json.JsonMapper.builder().build()
                    : (tools.jackson.databind.ObjectMapper) mapper;
        }

        @Override
        public String write(Object value) {
            try {
                return mapper.writeValueAsString(value);
            } catch (RuntimeException ignored) {
                throw new CriptaException("Cannot convert protected JSON");
            }
        }

        @Override
        public Object read(String json, Type type) {
            try {
                return mapper.readValue(json, mapper.getTypeFactory().constructType(type));
            } catch (RuntimeException ignored) {
                throw new CriptaException("Cannot convert protected JSON");
            }
        }
    }

    final class Jackson2Json implements JsonSupport {
        private final com.fasterxml.jackson.databind.ObjectMapper mapper;

        public Jackson2Json(Object mapper) {
            this.mapper = mapper == null ? new com.fasterxml.jackson.databind.ObjectMapper().findAndRegisterModules()
                    : (com.fasterxml.jackson.databind.ObjectMapper) mapper;
        }

        @Override
        public String write(Object value) {
            try {
                return mapper.writeValueAsString(value);
            } catch (com.fasterxml.jackson.core.JsonProcessingException | RuntimeException e) {
                throw new CriptaException("Could not write @Encrypted value as JSON", e);
            }
        }

        @Override
        public Object read(String json, Type type) {
            try {
                return mapper.readValue(json, mapper.getTypeFactory().constructType(type));
            } catch (com.fasterxml.jackson.core.JsonProcessingException | RuntimeException e) {
                throw new CriptaException("Could not read @Encrypted JSON value", e);
            }
        }
    }
}
