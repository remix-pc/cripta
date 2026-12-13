package io.github.remixpc.cofre.hibernate;

import io.github.remixpc.cofre.CofreException;
import io.github.remixpc.cofre.FieldCipher;

/**
 * Hands the {@link FieldCipher} to the Hibernate types, which Hibernate instantiates itself.
 * The Spring Boot starter registers it automatically; without Spring call {@link #register(FieldCipher)} at startup,
 * before the first entity is read or written.
 */
public final class CofreRegistry {
    private static volatile FieldCipher cipher;

    private CofreRegistry() {
    }

    public static void register(FieldCipher fieldCipher) {
        cipher = fieldCipher;
    }

    static FieldCipher cipher() {
        FieldCipher current = cipher;
        if (current == null) {
            throw new CofreException("No FieldCipher registered. Add cofre-spring-boot-starter, "
                    + "or call CofreRegistry.register(...) before using @Encrypted entities.");
        }
        return current;
    }
}
