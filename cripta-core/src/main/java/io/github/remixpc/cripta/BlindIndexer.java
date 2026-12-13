package io.github.remixpc.cripta;

import com.google.crypto.tink.Mac;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.util.Arrays;
import java.util.Base64;

/**
 * Blind index: a keyed hash (HMAC-SHA256) of the normalized value, stored next to the encrypted column so the row
 * can be found with {@code =} without decrypting anything.
 *
 * <p>Each index name gets its own domain, so the same e-mail in two indexes gives unrelated values.
 * The index reveals which rows hold equal values: do not index low-cardinality fields. After rotating the MAC keyset
 * the indexes must be recomputed, because new lookups use the new primary key.
 */
public final class BlindIndexer {
    /** Default output size: 16 bytes (128 bits), 22 Base64url characters. */
    public static final int DEFAULT_BYTES = 16;
    private static final Base64.Encoder B64 = Base64.getUrlEncoder().withoutPadding();

    private final Mac mac;

    public BlindIndexer(KeyProvider keys) {
        this.mac = Primitives.get(keys, Purpose.MAC, Mac.class);
    }

    /** Blind index with the default size. Null in, null out. */
    public String index(String indexName, String value, Normalize normalize) {
        return index(indexName, value, normalize, DEFAULT_BYTES);
    }

    /**
     * @param bytes output size, 8 to 32. Smaller values leak less (more rows share a value) but return false
     *              positives that the caller must filter after decrypting.
     */
    public String index(String indexName, String value, Normalize normalize, int bytes) {
        if (value == null) {
            return null;
        }
        if (bytes < 8 || bytes > 32) {
            throw new CriptaException("Blind index size must be between 8 and 32 bytes");
        }
        byte[] domain = Primitives.associatedData("bidx", indexName);
        byte[] normalized = normalize.apply(value).getBytes(StandardCharsets.UTF_8);
        byte[] input = new byte[domain.length + 1 + normalized.length];
        System.arraycopy(domain, 0, input, 0, domain.length);
        input[domain.length] = 0;
        System.arraycopy(normalized, 0, input, domain.length + 1, normalized.length);
        try {
            return B64.encodeToString(Arrays.copyOf(mac.computeMac(input), bytes));
        } catch (GeneralSecurityException e) {
            throw new CriptaException("Blind index failed for '" + indexName + "'", e);
        } finally {
            Arrays.fill(input, (byte) 0);
            Arrays.fill(normalized, (byte) 0);
        }
    }

    @Override
    public String toString() {
        return "BlindIndexer[HMAC_SHA256]";
    }
}
