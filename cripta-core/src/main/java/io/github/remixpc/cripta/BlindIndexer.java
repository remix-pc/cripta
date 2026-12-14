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

    /** Uses the MAC keyset of {@code keys}. */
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

    /**
     * Tokens to store for {@code value} in a search index: a space-separated, sorted list wrapped in spaces
     * (" a b c "), so {@code like '% token %'} finds the row. Sorted, so the order of words is not revealed.
     * Null in, null out.
     */
    public String searchTokens(String indexName, String value, SearchKind kind, Normalize normalize,
                               int minLength, int maxLength, int bytes) {
        if (value == null) {
            return null;
        }
        checkSearch(minLength, maxLength, bytes);
        java.util.TreeSet<String> tokens = new java.util.TreeSet<>();
        String v = normalize.apply(value);
        switch (kind) {
            case PREFIX -> prefixes(v, minLength, maxLength, s -> tokens.add(searchToken(indexName, s, bytes)));
            case WORDS -> words(v).forEach(w -> tokens.add(searchToken(indexName, w, bytes)));
            case WORD_PREFIXES -> words(v).forEach(w ->
                    prefixes(w, minLength, maxLength, s -> tokens.add(searchToken(indexName, s, bytes))));
        }
        return tokens.isEmpty() ? " " : " " + String.join(" ", tokens) + " ";
    }

    /**
     * Tokens to look for when searching {@code query}; a row matches if its index holds all of them. Queries longer
     * than {@code maxLength} are cut, so results may include rows that only share the first characters: filter them
     * after decrypting. Throws if the query (or one of its words) is shorter than {@code minLength}.
     */
    public java.util.List<String> searchTerms(String indexName, String query, SearchKind kind, Normalize normalize,
                                             int minLength, int maxLength, int bytes) {
        checkSearch(minLength, maxLength, bytes);
        String q = normalize.apply(query == null ? "" : query);
        java.util.List<String> parts = kind == SearchKind.PREFIX ? java.util.List.of(q) : words(q);
        if (parts.isEmpty()) {
            throw new CriptaException("Search needs at least " + minLength + " characters");
        }
        java.util.LinkedHashSet<String> terms = new java.util.LinkedHashSet<>();
        for (String part : parts) {
            if (kind != SearchKind.WORDS && part.codePointCount(0, part.length()) < minLength) {
                throw new CriptaException("Search needs at least " + minLength + " characters per "
                        + (kind == SearchKind.PREFIX ? "query" : "word"));
            }
            terms.add(searchToken(indexName, kind == SearchKind.WORDS ? part : cut(part, maxLength), bytes));
        }
        return java.util.List.copyOf(terms);
    }

    private static void checkSearch(int minLength, int maxLength, int bytes) {
        if (minLength < 1 || maxLength < minLength || maxLength > 64) {
            throw new CriptaException("Search index lengths must satisfy 1 <= minLength <= maxLength <= 64");
        }
        if (bytes < 4 || bytes > 16) {
            throw new CriptaException("Search token size must be between 4 and 16 bytes");
        }
    }

    private static java.util.List<String> words(String v) {
        return java.util.Arrays.stream(v.split("[^\\p{L}\\p{N}]+")).filter(w -> !w.isEmpty()).distinct().toList();
    }

    private static String cut(String s, int maxLength) {
        return s.codePointCount(0, s.length()) <= maxLength ? s : s.substring(0, s.offsetByCodePoints(0, maxLength));
    }

    /** Prefixes from minLength to maxLength code points; a value shorter than minLength yields itself. */
    private static void prefixes(String s, int minLength, int maxLength, java.util.function.Consumer<String> out) {
        int length = s.codePointCount(0, s.length());
        if (length == 0) {
            return;
        }
        if (length < minLength) {
            out.accept(s);
            return;
        }
        for (int n = minLength; n <= Math.min(length, maxLength); n++) {
            out.accept(s.substring(0, s.offsetByCodePoints(0, n)));
        }
    }

    /** Hex, so the token has no LIKE wildcards; a separate HMAC domain from blind indexes. */
    private String searchToken(String indexName, String text, int bytes) {
        byte[] domain = Primitives.associatedData("sidx", indexName);
        byte[] normalized = text.getBytes(StandardCharsets.UTF_8);
        byte[] input = new byte[domain.length + 1 + normalized.length];
        System.arraycopy(domain, 0, input, 0, domain.length);
        System.arraycopy(normalized, 0, input, domain.length + 1, normalized.length);
        try {
            return java.util.HexFormat.of().formatHex(Arrays.copyOf(mac.computeMac(input), bytes));
        } catch (GeneralSecurityException e) {
            throw new CriptaException("Search index failed for '" + indexName + "'", e);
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
