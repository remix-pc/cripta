package io.github.remixpc.cripta;

import java.nio.charset.StandardCharsets;

/**
 * What a keyset is used for. Each purpose gets its own keyset: a key is never reused across purposes.
 */
public enum Purpose {
    /** Randomized authenticated encryption of field values (AES-256-GCM). */
    AEAD,
    /** Deterministic authenticated encryption: same input, same output (AES-256-SIV). Allows {@code =} queries. */
    DAEAD,
    /** HMAC-SHA256: blind indexes and signed tokens. */
    MAC,
    /** Streaming encryption of files and large payloads (AES-256-GCM-HKDF, 4 KB segments). */
    STREAMING;

    /** Name used in environment variables, e.g. {@code CRIPTA_AEAD_KEYSET}. */
    public String envName() {
        return "CRIPTA_" + name() + "_KEYSET";
    }

    /** Name used in properties, e.g. {@code cripta.keysets.aead}. */
    public String propertyName() {
        return "cripta.keysets." + name().toLowerCase();
    }

    /** Associated data bound to an encrypted keyset, so a keyset for one purpose cannot be loaded as another. */
    byte[] keysetAssociatedData() {
        return ("cripta-keyset:" + name().toLowerCase()).getBytes(StandardCharsets.UTF_8);
    }
}
