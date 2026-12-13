package io.github.remixpc.cripta.hibernate;

import io.github.remixpc.cripta.CriptaException;
import io.github.remixpc.cripta.FieldCipher;

/**
 * Hands the {@link FieldCipher} to the Hibernate types, which Hibernate instantiates itself.
 * The Spring Boot starter registers it automatically; without Spring call {@link #register(FieldCipher)} at startup,
 * before the first entity is read or written.
 */
public final class CriptaRegistry {
    private static volatile FieldCipher cipher;

    private CriptaRegistry() {
    }

    public static void register(FieldCipher fieldCipher) {
        cipher = fieldCipher;
    }

    static FieldCipher cipher() {
        FieldCipher current = cipher;
        if (current == null) {
            throw new CriptaException("No FieldCipher registered. Add cripta-spring-boot-starter, "
                    + "or call CriptaRegistry.register(...) before using @Encrypted entities.");
        }
        return current;
    }
}
