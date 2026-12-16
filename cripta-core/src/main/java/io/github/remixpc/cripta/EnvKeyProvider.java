package io.github.remixpc.cripta;

import com.google.crypto.tink.Aead;

import java.util.Map;

/**
 * Loads keysets from environment variables:
 * <ul>
 *   <li>{@code CRIPTA_KMS_URI}: master key in a KMS (needs a cripta-kms-* module), or</li>
 *   <li>{@code CRIPTA_MASTER_KEY}: Base64 32-byte key that encrypted the keysets</li>
 *   <li>{@code CRIPTA_AEAD_KEYSET}: encrypted keyset JSON</li>
 *   <li>{@code CRIPTA_ALLOW_CLEARTEXT_KEYSET=true}: accept cleartext keysets (development only)</li>
 *   <li>{@code CRIPTA_ALLOW_NONSTANDARD_KEYSETS=true}: accept keys with other parameters than cripta's (migration only)</li>
 * </ul>
 */
public final class EnvKeyProvider {
    private EnvKeyProvider() {
    }

    public static KeyProvider fromEnvironment() {
        return from(System.getenv());
    }

    /** {@code CRIPTA_KMS_URI} wins over {@code CRIPTA_MASTER_KEY}; null if neither is set. */
    public static Aead masterKey(Map<String, String> env) {
        String kms = env.get("CRIPTA_KMS_URI");
        if (kms != null && !kms.isBlank()) {
            return MasterKey.fromKms(kms);
        }
        String master = env.get("CRIPTA_MASTER_KEY");
        return master == null || master.isBlank() ? null : MasterKey.fromBase64(master);
    }

    public static KeyProvider from(Map<String, String> env) {
        Aead masterKey = masterKey(env);
        boolean allowCleartext = Boolean.parseBoolean(env.get("CRIPTA_ALLOW_CLEARTEXT_KEYSET"));
        boolean allowNonstandard = Boolean.parseBoolean(env.get("CRIPTA_ALLOW_NONSTANDARD_KEYSETS"));
        StaticKeyProvider.Builder builder = StaticKeyProvider.builder();
        for (Purpose purpose : Purpose.values()) {
            String json = env.get(purpose.envName());
            if (json != null && !json.isBlank()) {
                builder.keyset(purpose, Keysets.fromJson(json, purpose, masterKey, allowCleartext, allowNonstandard));
            }
        }
        return builder.build();
    }
}
