package io.github.remixpc.cripta.spring;

import io.github.remixpc.cripta.Purpose;
import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * <pre>
 * cripta:
 *   master-key: ${CRIPTA_MASTER_KEY}          # Base64, 32 bytes; encrypts the keysets
 *   keysets:
 *     aead: ${CRIPTA_AEAD_KEYSET}             # required: @Encrypted
 *     daead: ${CRIPTA_DAEAD_KEYSET}           # optional: @Encrypted(mode = DETERMINISTIC)
 *     mac: ${CRIPTA_MAC_KEYSET}               # optional: @BlindIndex, signed tokens
 *     streaming-file: /run/secrets/stream.json  # optional: StreamCipher (any keyset can be a *-file)
 *   allow-cleartext-keyset: false             # true only for local development
 *   password:
 *     pepper: ${CRIPTA_PASSWORD_PEPPER:}
 *     memory-kib: 19456
 *     iterations: 2
 *     parallelism: 1
 * </pre>
 * When a keyset property is empty the matching environment variable ({@code CRIPTA_<PURPOSE>_KEYSET}) is used.
 */
@ConfigurationProperties("cripta")
public class CriptaProperties {
    /** Base64-encoded 32-byte key that encrypts the keysets. Falls back to CRIPTA_MASTER_KEY. */
    private String masterKey;

    /** Accept keysets stored in cleartext. Development only. */
    private boolean allowCleartextKeyset;

    private final KeysetSource keysets = new KeysetSource();
    private final PasswordSettings password = new PasswordSettings();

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

    public PasswordSettings getPassword() {
        return password;
    }

    /** Each keyset is given inline (JSON) or as a file path. */
    public static class KeysetSource {
        private String aead;
        private String aeadFile;
        private String daead;
        private String daeadFile;
        private String mac;
        private String macFile;
        private String streaming;
        private String streamingFile;

        String json(Purpose purpose) {
            return switch (purpose) {
                case AEAD -> aead;
                case DAEAD -> daead;
                case MAC -> mac;
                case STREAMING -> streaming;
            };
        }

        String file(Purpose purpose) {
            return switch (purpose) {
                case AEAD -> aeadFile;
                case DAEAD -> daeadFile;
                case MAC -> macFile;
                case STREAMING -> streamingFile;
            };
        }

        public String getAead() { return aead; }
        public void setAead(String aead) { this.aead = aead; }
        public String getAeadFile() { return aeadFile; }
        public void setAeadFile(String aeadFile) { this.aeadFile = aeadFile; }
        public String getDaead() { return daead; }
        public void setDaead(String daead) { this.daead = daead; }
        public String getDaeadFile() { return daeadFile; }
        public void setDaeadFile(String daeadFile) { this.daeadFile = daeadFile; }
        public String getMac() { return mac; }
        public void setMac(String mac) { this.mac = mac; }
        public String getMacFile() { return macFile; }
        public void setMacFile(String macFile) { this.macFile = macFile; }
        public String getStreaming() { return streaming; }
        public void setStreaming(String streaming) { this.streaming = streaming; }
        public String getStreamingFile() { return streamingFile; }
        public void setStreamingFile(String streamingFile) { this.streamingFile = streamingFile; }
    }

    /** Argon2id settings. Defaults are the OWASP minimum. */
    public static class PasswordSettings {
        /** Optional secret mixed into every password hash, kept outside the database. */
        private String pepper;
        private int memoryKib = 19_456;
        private int iterations = 2;
        private int parallelism = 1;

        public String getPepper() { return pepper; }
        public void setPepper(String pepper) { this.pepper = pepper; }
        public int getMemoryKib() { return memoryKib; }
        public void setMemoryKib(int memoryKib) { this.memoryKib = memoryKib; }
        public int getIterations() { return iterations; }
        public void setIterations(int iterations) { this.iterations = iterations; }
        public int getParallelism() { return parallelism; }
        public void setParallelism(int parallelism) { this.parallelism = parallelism; }

        @Override
        public String toString() {
            return "PasswordSettings[pepper=" + (pepper == null ? "unset" : "***") + "]";
        }
    }

    @Override
    public String toString() {
        return "CriptaProperties[masterKey=" + (masterKey == null ? "unset" : "***")
                + ", allowCleartextKeyset=" + allowCleartextKeyset + "]";
    }
}
