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

    /**
     * Master key in a KMS, e.g. aws-kms://..., gcp-kms://... or vault-transit://key. Wins over master-key. Needs the
     * matching cripta-kms-* module. Falls back to CRIPTA_KMS_URI.
     */
    private String kmsUri;

    /** Accept keysets stored in cleartext. Development only. */
    private boolean allowCleartextKeyset;

    /** Accept keys with other parameters than the ones cripta generates (e.g. AES-128). Only while migrating away. */
    private boolean allowNonstandardKeysets;

    public boolean isAllowNonstandardKeysets() {
        return allowNonstandardKeysets;
    }

    public void setAllowNonstandardKeysets(boolean allowNonstandardKeysets) {
        this.allowNonstandardKeysets = allowNonstandardKeysets;
    }

    private final KeysetSource keysets = new KeysetSource();
    private final PasswordSettings password = new PasswordSettings();
    private final SubjectSettings subjects = new SubjectSettings();
    private final RotationSettings rotation = new RotationSettings();

    public RotationSettings getRotation() {
        return rotation;
    }

    /** Background re-encryption of @Encrypted columns after a key rotation. */
    public static class RotationSettings {
        /** Re-encrypt every @Encrypted column in the background once the app is ready. Turn on in one instance. */
        private boolean reencryptOnStartup;
        /** Rows per batch; each batch is its own transaction. */
        private int batchSize = 200;
        /** Pause between batches, to limit load on the database. */
        private java.time.Duration pause = java.time.Duration.ofMillis(100);
        /** Also encrypt values that are still plaintext. */
        private boolean fromPlaintext;
        /** How long /actuator/cripta reuses a column scan. */
        private java.time.Duration statusCacheTtl = java.time.Duration.ofMinutes(5);

        public boolean isReencryptOnStartup() { return reencryptOnStartup; }
        public void setReencryptOnStartup(boolean v) { this.reencryptOnStartup = v; }
        public int getBatchSize() { return batchSize; }
        public void setBatchSize(int batchSize) { this.batchSize = batchSize; }
        public java.time.Duration getPause() { return pause; }
        public void setPause(java.time.Duration pause) { this.pause = pause; }
        public boolean isFromPlaintext() { return fromPlaintext; }
        public void setFromPlaintext(boolean fromPlaintext) { this.fromPlaintext = fromPlaintext; }
        public java.time.Duration getStatusCacheTtl() { return statusCacheTtl; }
        public void setStatusCacheTtl(java.time.Duration statusCacheTtl) { this.statusCacheTtl = statusCacheTtl; }
    }

    public String getKmsUri() {
        return kmsUri;
    }

    public void setKmsUri(String kmsUri) {
        this.kmsUri = kmsUri;
    }

    private final AuditSettings audit = new AuditSettings();

    public AuditSettings getAudit() {
        return audit;
    }

    /** Access audit of encrypted fields (CriptaAudit). */
    public static class AuditSettings {
        /** Send an event for every load, insert, update and delete of an entity with encrypted fields. */
        private boolean enabled;
        /** Logger used when no CriptaAudit.Sink bean exists. */
        private String logger = "cripta.audit";

        public boolean isEnabled() { return enabled; }
        public void setEnabled(boolean enabled) { this.enabled = enabled; }
        public String getLogger() { return logger; }
        public void setLogger(String logger) { this.logger = logger; }
    }

    private final JsonSettings json = new JsonSettings();

    public JsonSettings getJson() {
        return json;
    }

    /** {@code @JsonEncrypted} in the Jackson modules. */
    public static class JsonSettings {
        /**
         * Also read values written before 1.3, whose context had no {@code json:} prefix. For migrating stored JSON
         * (caches, queues) only: while on, a DTO accepts values of a database column with the same name.
         */
        private boolean acceptLegacyContext;

        public boolean isAcceptLegacyContext() { return acceptLegacyContext; }
        public void setAcceptLegacyContext(boolean acceptLegacyContext) { this.acceptLegacyContext = acceptLegacyContext; }
    }

    private final TenantSettings tenants = new TenantSettings();

    public TenantSettings getTenants() {
        return tenants;
    }

    /** One key per tenant for randomized {@code @Encrypted} values ({@code TenantCipher}). Needs a DataSource. */
    public static class TenantSettings {
        /** Encrypt randomized {@code @Encrypted} values with the current tenant's key. */
        private boolean enabled;
        /** Table that holds the encrypted tenant keys. */
        private String table = "cripta_tenant_key";
        /** Create the table on startup if it is missing. */
        private boolean createTable = true;
        /**
         * Refuse to read randomized values that are not under a tenant key. Turn on once all data was written with
         * tenant keys: it stops values written with the application key from being moved between tenants.
         */
        private boolean strict;
        /** How long a node keeps a tenant key in memory. */
        private java.time.Duration cacheTtl = java.time.Duration.ofMinutes(5);

        public boolean isEnabled() { return enabled; }
        public void setEnabled(boolean enabled) { this.enabled = enabled; }
        public String getTable() { return table; }
        public void setTable(String table) { this.table = table; }
        public boolean isCreateTable() { return createTable; }
        public void setCreateTable(boolean createTable) { this.createTable = createTable; }
        public java.time.Duration getCacheTtl() { return cacheTtl; }
        public void setCacheTtl(java.time.Duration cacheTtl) { this.cacheTtl = cacheTtl; }
        public boolean isStrict() { return strict; }
        public void setStrict(boolean strict) { this.strict = strict; }
    }

    public SubjectSettings getSubjects() {
        return subjects;
    }

    /** Per-person keys for crypto-shredding ({@code SubjectCipher}). Needs a DataSource. */
    public static class SubjectSettings {
        /** Create the SubjectCipher bean. */
        private boolean enabled;
        /** Table that holds the encrypted per-person keys. */
        private String table = "cripta_subject_key";
        /** Create the table on startup if it is missing. */
        private boolean createTable = true;
        /** How long a node keeps a key in memory; a forgotten person stays readable on other nodes up to this long. */
        private java.time.Duration cacheTtl = java.time.Duration.ofSeconds(60);

        public boolean isEnabled() { return enabled; }
        public void setEnabled(boolean enabled) { this.enabled = enabled; }
        public String getTable() { return table; }
        public void setTable(String table) { this.table = table; }
        public boolean isCreateTable() { return createTable; }
        public void setCreateTable(boolean createTable) { this.createTable = createTable; }
        public java.time.Duration getCacheTtl() { return cacheTtl; }
        public void setCacheTtl(java.time.Duration cacheTtl) { this.cacheTtl = cacheTtl; }
    }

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
        return "CriptaProperties[masterKey=" + (masterKey == null ? "unset" : "***") + ", kmsUri=" + kmsUri
                + ", allowCleartextKeyset=" + allowCleartextKeyset + "]";
    }
}
