package io.github.remixpc.cripta;

import com.google.crypto.tink.Mac;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Instant;
import java.util.Base64;

/**
 * API keys, opaque tokens and signed, expiring values (e.g. password-reset or download links).
 *
 * <ul>
 *   <li>{@link #newApiKey(String)}: show the token to the user once, store only {@link ApiKey#hash()}.</li>
 *   <li>{@link #sign(String, Instant, String)} / {@link #verify(String, String)}: HMAC-SHA256 over the payload,
 *       expiry and context. Needs the MAC keyset. The payload is readable, not secret.</li>
 * </ul>
 */
public final class TokenService {
    private static final Base64.Encoder B64 = Base64.getUrlEncoder().withoutPadding();
    private static final Base64.Decoder B64D = Base64.getUrlDecoder();
    private static final SecureRandom RANDOM = new SecureRandom();

    private final transient Mac mac;
    private final Clock clock;

    /** Works without a MAC keyset too; then only API keys and random tokens are available. */
    public TokenService(KeyProvider keys) {
        this(keys, Clock.systemUTC());
    }

    public TokenService(KeyProvider keys, Clock clock) {
        this.mac = keys.has(Purpose.MAC) ? Primitives.get(keys, Purpose.MAC, Mac.class) : null;
        this.clock = clock;
    }

    /** An API key and the hash to store. */
    public static final class ApiKey {
        private final transient String token;
        private final transient String hash;

        public ApiKey(String token, String hash) {
            this.token = token;
            this.hash = hash;
        }

        public String token() { return token; }
        public String hash() { return hash; }

        @Override
        public String toString() {
            return "ApiKey[REDACTED]";
        }
    }

    /** A new API key like {@code prefix_k3J...}: 256 random bits. The prefix helps secret scanners find leaks. */
    public ApiKey newApiKey(String prefix) {
        if (prefix == null || !prefix.matches("[a-z][a-z0-9]{1,15}")) {
            throw new CriptaException("API key prefix must be 2-16 lowercase letters or digits, starting with a letter");
        }
        String token = prefix + "_" + randomToken(32);
        return new ApiKey(token, hash(token));
    }

    /** {@code bytes} random bytes, Base64url. */
    public String randomToken(int bytes) {
        if (bytes < 16) {
            throw new CriptaException("Tokens need at least 16 random bytes");
        }
        byte[] raw = new byte[bytes];
        RANDOM.nextBytes(raw);
        return B64.encodeToString(raw);
    }

    /**
     * SHA-256 of a high-entropy token, Base64url. Plain SHA-256 is right here: tokens are random, so there is
     * nothing to brute-force. Never use it for passwords (use {@code PasswordHasher}).
     */
    public String hash(String token) {
        require(token, "token");
        try {
            return B64.encodeToString(MessageDigest.getInstance("SHA-256").digest(token.getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    /** Constant-time comparison of a presented token with a stored hash. */
    public boolean matches(String token, String storedHash) {
        if (token == null || storedHash == null) {
            return false;
        }
        return MessageDigest.isEqual(hash(token).getBytes(StandardCharsets.US_ASCII),
                storedHash.getBytes(StandardCharsets.US_ASCII));
    }

    /** {@code base64url(payload).expiryEpochSeconds.base64url(tag)} */
    public String sign(String payload, Instant expiresAt, String context) {
        require(payload, "payload");
        require(expiresAt, "expiresAt");
        require(context, "context");
        String body = B64.encodeToString(payload.getBytes(StandardCharsets.UTF_8)) + "." + expiresAt.getEpochSecond();
        try {
            return body + "." + B64.encodeToString(requireMac().computeMac(signedBytes(body, context)));
        } catch (GeneralSecurityException e) {
            throw new CriptaException("Signing failed", e);
        }
    }

    /**
     * Returns the payload if the signature is valid for this context and not expired.
     *
     * @throws CriptaException if the value is malformed, tampered, signed for another context, or expired
     */
    public String verify(String signed, String context) {
        return CriptaObservers.observe("token", "verify", () -> verify0(signed, context));
    }

    private String verify0(String signed, String context) {
        require(context, "context");
        String[] parts = signed == null ? new String[0] : signed.split("\\.", -1);
        if (parts.length != 3) {
            throw new CriptaException("Malformed signed value");
        }
        String body = parts[0] + "." + parts[1];
        try {
            requireMac().verifyMac(B64D.decode(parts[2]), signedBytes(body, context));
        } catch (GeneralSecurityException | IllegalArgumentException e) {
            throw new CriptaException("Invalid signature");
        }
        long expiry;
        try {
            expiry = Long.parseLong(parts[1]);
        } catch (NumberFormatException e) {
            throw new CriptaException("Malformed signed value");
        }
        if (!clock.instant().isBefore(Instant.ofEpochSecond(expiry))) {
            throw new CriptaException("Signed value expired");
        }
        return new String(B64D.decode(parts[0]), StandardCharsets.UTF_8);
    }

    private static void require(Object value, String name) {
        if (value == null) {
            throw new CriptaException(name + " must not be null");
        }
    }

    private static byte[] signedBytes(String body, String context) {
        byte[] domain = Primitives.associatedData("sign", context);
        byte[] bodyBytes = body.getBytes(StandardCharsets.US_ASCII);
        byte[] out = new byte[domain.length + 1 + bodyBytes.length];
        System.arraycopy(domain, 0, out, 0, domain.length);
        System.arraycopy(bodyBytes, 0, out, domain.length + 1, bodyBytes.length);
        return out;
    }

    private Mac requireMac() {
        if (mac == null) {
            throw new CriptaException("Signing needs a MAC keyset (" + Purpose.MAC.envName() + ")");
        }
        return mac;
    }
}
