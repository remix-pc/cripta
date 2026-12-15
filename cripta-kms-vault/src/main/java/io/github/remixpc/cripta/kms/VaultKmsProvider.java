package io.github.remixpc.cripta.kms;

import com.google.crypto.tink.Aead;
import io.github.remixpc.cripta.CriptaException;
import io.github.remixpc.cripta.KmsProvider;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.time.Duration;
import java.util.Arrays;
import java.util.Base64;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * {@code vault-transit://<key>} or {@code vault-transit://<mount>/<key>} (default mount {@code transit}).
 * Reads {@code VAULT_ADDR} and {@code VAULT_TOKEN} (env or system properties). The key never leaves Vault.
 *
 * <p>Associated data is bound by placing a SHA-256 of it inside the encrypted payload and checking it on decrypt,
 * so this works with any Transit key type.
 */
public final class VaultKmsProvider implements KmsProvider {
    public static final String PREFIX = "vault-transit://";
    /** A mount or key name; "." and ".." would move the request out of /v1/&lt;mount&gt;/. */
    private static final Pattern NAME = Pattern.compile("(?!\\.{1,2}$)[A-Za-z0-9_.-]+");
    /** What Transit returns: vault:v&lt;version&gt;:&lt;base64&gt;. Checked before the value goes into a JSON body. */
    private static final Pattern CIPHERTEXT = Pattern.compile("vault:v\\d{1,9}:[A-Za-z0-9+/=]+");
    private static final Pattern FIELD = Pattern.compile("\"(ciphertext|plaintext)\"\\s*:\\s*\"([^\"]+)\"");

    @Override
    public boolean supports(String keyUri) {
        return keyUri != null && keyUri.startsWith(PREFIX);
    }

    @Override
    public Aead aead(String keyUri) {
        String[] path = keyUri.substring(PREFIX.length()).split("/");
        if (path.length < 1 || path.length > 2 || !Arrays.stream(path).allMatch(p -> NAME.matcher(p).matches())) {
            throw new CriptaException("Invalid Vault URI; expected vault-transit://[mount/]key");
        }
        String mount = path.length == 2 ? path[0] : "transit";
        String key = path[path.length - 1];
        String addr = setting("VAULT_ADDR");
        String token = setting("VAULT_TOKEN");
        if (addr == null || token == null) {
            throw new CriptaException("VAULT_ADDR and VAULT_TOKEN must be set to use " + PREFIX);
        }
        URI base;
        try {
            base = URI.create(addr.replaceAll("/+$", "") + "/v1/" + mount + "/");
        } catch (IllegalArgumentException e) {
            throw new CriptaException("VAULT_ADDR is not a valid URL");
        }
        requireSecureTransport(base);
        return new TransitAead(base, key, token);
    }

    /**
     * The Vault token travels in a header, so plain http is only accepted on this machine (loopback), or when
     * {@code CRIPTA_VAULT_ALLOW_HTTP=true} says the network is trusted.
     */
    private static void requireSecureTransport(URI base) {
        String scheme = base.getScheme() == null ? "" : base.getScheme().toLowerCase(java.util.Locale.ROOT);
        if (scheme.equals("https")) {
            return;
        }
        if (!scheme.equals("http")) {
            throw new CriptaException("VAULT_ADDR must be an https:// URL");
        }
        if (isLoopback(base.getHost()) || Boolean.parseBoolean(setting("CRIPTA_VAULT_ALLOW_HTTP"))) {
            return;
        }
        throw new CriptaException("VAULT_ADDR uses plain http to another host, which would send the Vault token"
                + " unencrypted. Use https://, or set CRIPTA_VAULT_ALLOW_HTTP=true on a trusted network.");
    }

    private static boolean isLoopback(String host) {
        if (host == null) {
            return false;
        }
        String h = host.toLowerCase(java.util.Locale.ROOT);
        // Literal addresses only (no DNS lookup): 127.0.0.0/8, ::1, and the localhost name.
        return h.equals("localhost") || h.matches("127(\\.\\d{1,3}){3}") || h.equals("[::1]") || h.equals("::1");
    }

    private static String setting(String name) {
        String v = System.getProperty(name, System.getenv(name));
        return v == null || v.isBlank() ? null : v;
    }

    private static final class TransitAead implements Aead {
        private final HttpClient http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(5)).build();
        private final URI base;
        private final String key;
        private final String token;

        TransitAead(URI base, String key, String token) {
            this.base = base;
            this.key = key;
            this.token = token;
        }

        @Override
        public byte[] encrypt(byte[] plaintext, byte[] associatedData) throws GeneralSecurityException {
            byte[] bound = ByteBuffer.allocate(32 + plaintext.length).put(digest(associatedData)).put(plaintext).array();
            String ct = call("encrypt", "plaintext", Base64.getEncoder().encodeToString(bound), "ciphertext");
            return ct.getBytes(StandardCharsets.UTF_8);
        }

        @Override
        public byte[] decrypt(byte[] ciphertext, byte[] associatedData) throws GeneralSecurityException {
            String ct = new String(ciphertext, StandardCharsets.UTF_8);
            if (!CIPHERTEXT.matcher(ct).matches()) {
                throw new GeneralSecurityException("Not a Vault Transit ciphertext");
            }
            byte[] bound = Base64.getDecoder().decode(call("decrypt", "ciphertext", ct, "plaintext"));
            if (bound.length < 32 || !MessageDigest.isEqual(Arrays.copyOf(bound, 32), digest(associatedData))) {
                throw new GeneralSecurityException("Associated data does not match");
            }
            return Arrays.copyOfRange(bound, 32, bound.length);
        }

        private String call(String op, String field, String value, String resultField) throws GeneralSecurityException {
            HttpRequest request = HttpRequest.newBuilder(base.resolve(op + "/" + key))
                    .timeout(Duration.ofSeconds(10))
                    .header("X-Vault-Token", token)
                    .header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString("{\"" + field + "\":\"" + value + "\"}"))
                    .build();
            try {
                HttpResponse<String> response = http.send(request, HttpResponse.BodyHandlers.ofString());
                if (response.statusCode() != 200) {
                    throw new GeneralSecurityException("Vault Transit " + op + " failed with HTTP " + response.statusCode());
                }
                Matcher m = FIELD.matcher(response.body());
                while (m.find()) {
                    if (m.group(1).equals(resultField)) {
                        return m.group(2);
                    }
                }
                throw new GeneralSecurityException("Vault Transit " + op + " returned no " + resultField);
            } catch (IOException e) {
                throw new GeneralSecurityException("Vault unreachable", e);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                throw new GeneralSecurityException("Interrupted", e);
            }
        }

        private static byte[] digest(byte[] associatedData) throws GeneralSecurityException {
            return MessageDigest.getInstance("SHA-256").digest(associatedData == null ? new byte[0] : associatedData);
        }
    }
}
