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

    /** Base64 (url or standard, per {@code decoder}), or null if malformed: callers treat that as "unknown key". */
    static byte[] decodeOrNull(java.util.Base64.Decoder decoder, String text) {
        try {
            return decoder.decode(text);
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    /** Key id in a Tink ciphertext with the TINK output prefix (0x01 + 4-byte id), or -1. */
    static int tinkKeyId(byte[] ciphertext, int offset) {
        if (ciphertext == null || ciphertext.length < offset + 5 || ciphertext[offset] != 0x01) {
            return -1;
        }
        return java.nio.ByteBuffer.wrap(ciphertext, offset + 1, 4).getInt();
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
