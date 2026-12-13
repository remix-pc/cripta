package io.github.remixpc.cripta;

import com.google.crypto.tink.Aead;

import java.util.Map;

/**
 * Loads keysets from environment variables:
 * <ul>
 *   <li>{@code CRIPTA_MASTER_KEY}: Base64 32-byte key that encrypted the keysets</li>
 *   <li>{@code CRIPTA_AEAD_KEYSET}: encrypted keyset JSON</li>
 *   <li>{@code CRIPTA_ALLOW_CLEARTEXT_KEYSET=true}: accept cleartext keysets (development only)</li>
 * </ul>
 */
public final class EnvKeyProvider {
    private EnvKeyProvider() {
    }

    public static KeyProvider fromEnvironment() {
        return from(System.getenv());
    }

    static KeyProvider from(Map<String, String> env) {
        String master = env.get("CRIPTA_MASTER_KEY");
        Aead masterKey = master == null || master.isBlank() ? null : MasterKey.fromBase64(master);
        boolean allowCleartext = Boolean.parseBoolean(env.get("CRIPTA_ALLOW_CLEARTEXT_KEYSET"));
        StaticKeyProvider.Builder builder = StaticKeyProvider.builder();
        for (Purpose purpose : Purpose.values()) {
            String json = env.get(purpose.envName());
            if (json != null && !json.isBlank()) {
                builder.keyset(purpose, Keysets.fromJson(json, purpose, masterKey, allowCleartext));
            }
        }
        return builder.build();
    }
}
