package io.github.remixpc.cofre.spring;

import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * <pre>
 * cofre:
 *   master-key: ${COFRE_MASTER_KEY}        # Base64, 32 bytes; encrypts the keysets
 *   keysets:
 *     aead: ${COFRE_AEAD_KEYSET}           # encrypted Tink keyset JSON...
 *     aead-file: /run/secrets/aead.json    # ...or a file containing it
 *   allow-cleartext-keyset: false          # true only for local development
 * </pre>
 * When a property is empty the environment variables {@code COFRE_MASTER_KEY} and {@code COFRE_AEAD_KEYSET} are used.
 */
@ConfigurationProperties("cofre")
public class CofreProperties {
    /** Base64-encoded 32-byte key that encrypts the keysets. Falls back to COFRE_MASTER_KEY. */
    private String masterKey;

    /** Accept keysets stored in cleartext. Development only. */
    private boolean allowCleartextKeyset;

    private final KeysetSource keysets = new KeysetSource();

    public String getMasterKey() {
        return masterKey;
    }

    public void setMasterKey(String masterKey) {
        this.masterKey = masterKey;
    }

    public boolean isAllowCleartextKeyset() {
        return allowCleartextKeyset;
    }

    public void setAllowCleartextKeyset(boolean allowCleartextKeyset) {
        this.allowCleartextKeyset = allowCleartextKeyset;
    }

    public KeysetSource getKeysets() {
        return keysets;
    }

    public static class KeysetSource {
        /** AEAD keyset JSON. Falls back to COFRE_AEAD_KEYSET. */
        private String aead;

        /** Path of a file holding the AEAD keyset JSON. Used when {@code aead} is empty. */
        private String aeadFile;

        public String getAead() {
            return aead;
        }

        public void setAead(String aead) {
            this.aead = aead;
        }

        public String getAeadFile() {
            return aeadFile;
        }

        public void setAeadFile(String aeadFile) {
            this.aeadFile = aeadFile;
        }
    }

    @Override
    public String toString() {
        return "CofreProperties[masterKey=" + (masterKey == null ? "unset" : "***")
                + ", allowCleartextKeyset=" + allowCleartextKeyset + "]";
    }
}
