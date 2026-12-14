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
            return new Jackson3Json((tools.jackson.databind.ObjectMapper) mapper);
        }
        if (mapper instanceof com.fasterxml.jackson.databind.ObjectMapper jackson2) {
            return new Jackson2Json(jackson2);
        }
        throw new CriptaException("Unsupported JSON mapper " + mapper.getClass().getName());
    }

    static JsonSupport detect() {
        if (present("tools.jackson.databind.json.JsonMapper")) {
            return new Jackson3Json(tools.jackson.databind.json.JsonMapper.builder().build());
        }
        if (present("com.fasterxml.jackson.databind.ObjectMapper")) {
            return new Jackson2Json(new com.fasterxml.jackson.databind.ObjectMapper().findAndRegisterModules());
        }
        throw new CriptaException("@Encrypted on complex types needs Jackson (3 or 2) on the classpath");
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

        Jackson3Json(tools.jackson.databind.ObjectMapper mapper) {
            this.mapper = mapper;
        }

        @Override
        public String write(Object value) {
            return mapper.writeValueAsString(value);
        }

        @Override
        public Object read(String json, Type type) {
            return mapper.readValue(json, mapper.getTypeFactory().constructType(type));
        }
    }

    final class Jackson2Json implements JsonSupport {
        private final com.fasterxml.jackson.databind.ObjectMapper mapper;

        Jackson2Json(com.fasterxml.jackson.databind.ObjectMapper mapper) {
            this.mapper = mapper;
        }

        @Override
        public String write(Object value) {
            try {
                return mapper.writeValueAsString(value);
            } catch (com.fasterxml.jackson.core.JsonProcessingException e) {
                throw new CriptaException("Could not write @Encrypted value as JSON", e);
            }
        }

        @Override
        public Object read(String json, Type type) {
            try {
                return mapper.readValue(json, mapper.getTypeFactory().constructType(type));
            } catch (com.fasterxml.jackson.core.JsonProcessingException e) {
                throw new CriptaException("Could not read @Encrypted JSON value", e);
            }
        }
    }
}
