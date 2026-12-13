package io.github.remixpc.cripta;

import com.google.crypto.tink.RegistryConfiguration;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;

/** Shared helpers: primitive creation and unambiguous associated data. */
final class Primitives {
    private Primitives() {
    }

    static <P> P get(KeyProvider keys, Purpose purpose, Class<P> type) {
        try {
            Keysets.register();
            return keys.keyset(purpose).getPrimitive(RegistryConfiguration.get(), type);
        } catch (GeneralSecurityException e) {
            throw new CriptaException("Could not create " + type.getSimpleName() + " for " + purpose, e);
        }
    }

    /**
     * {@code "cripta1|<domain>|<len>:<context>"}: the length prefix keeps contexts containing {@code |} from colliding.
     */
    static byte[] associatedData(String domain, String context) {
        if (context == null || context.isBlank()) {
            throw new CriptaException("Context must not be blank");
        }
        return ("cripta1|" + domain + "|" + context.length() + ":" + context).getBytes(StandardCharsets.UTF_8);
    }
}
