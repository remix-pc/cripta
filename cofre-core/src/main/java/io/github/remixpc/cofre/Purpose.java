package io.github.remixpc.cofre;

/**
 * What a keyset is used for. Each purpose gets its own keyset: a key is never reused across purposes.
 */
public enum Purpose {
    /** Randomized authenticated encryption of field values (AES-256-GCM). */
    AEAD;

    /** Name used in environment variables and properties, e.g. {@code COFRE_AEAD_KEYSET}. */
    public String envName() {
        return "COFRE_" + name() + "_KEYSET";
    }

    /** Associated data bound to an encrypted keyset, so a keyset for one purpose cannot be loaded as another. */
    byte[] keysetAssociatedData() {
        return ("cofre-keyset:" + name().toLowerCase()).getBytes(java.nio.charset.StandardCharsets.UTF_8);
    }
}
