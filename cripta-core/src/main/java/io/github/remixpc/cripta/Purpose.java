package io.github.remixpc.cripta;

/**
 * What a keyset is used for. Each purpose gets its own keyset: a key is never reused across purposes.
 */
public enum Purpose {
    /** Randomized authenticated encryption of field values (AES-256-GCM). */
    AEAD;

    /** Name used in environment variables and properties, e.g. {@code CRIPTA_AEAD_KEYSET}. */
    public String envName() {
        return "CRIPTA_" + name() + "_KEYSET";
    }

    /** Associated data bound to an encrypted keyset, so a keyset for one purpose cannot be loaded as another. */
    byte[] keysetAssociatedData() {
        return ("cripta-keyset:" + name().toLowerCase()).getBytes(java.nio.charset.StandardCharsets.UTF_8);
    }
}
