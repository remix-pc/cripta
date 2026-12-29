package io.github.remixpc.cripta;

import com.google.crypto.tink.Mac;

import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.util.Base64;
import java.util.List;

/**
 * Binds the encrypted values of a row to that row: an HMAC over the entity name, the row id and the plaintext of
 * every covered field. Field encryption alone is bound to the column, so someone with write access to the database
 * could copy a value from one row to another (give patient A the diagnosis of patient B) and it would still decrypt.
 * With a row tag that row fails verification when loaded.
 *
 * <p>Verification accepts tags made with any key of the MAC keyset, so rotating it needs no re-tagging; rows get the
 * new key on their next update.
 */
public final class RowTagger {
    private static final Base64.Encoder B64 = Base64.getUrlEncoder().withoutPadding();
    private static final Base64.Decoder B64D = Base64.getUrlDecoder();

    private final transient Mac mac;

    public RowTagger(KeyProvider keys) {
        this.mac = Primitives.get(keys, Purpose.MAC, Mac.class);
    }

    /**
     * @param entity name of the entity or table, e.g. {@code "Cliente"}
     * @param id     row id; must not be null
     * @param values canonical bytes of each covered field, in a fixed order (null for null values)
     * @return 43 Base64url characters
     */
    public String tag(String entity, Object id, List<byte[]> values) {
        try {
            return B64.encodeToString(mac.computeMac(input(entity, id, values)));
        } catch (GeneralSecurityException e) {
            throw new CriptaException("Row tag computation failed", e);
        }
    }

    /** True if the tag matches; false for a wrong, malformed or missing tag. */
    public boolean verify(String tag, String entity, Object id, List<byte[]> values) {
        return CriptaObservers.check("row_tag", "verify", verify0(tag, entity, id, values));
    }

    private boolean verify0(String tag, String entity, Object id, List<byte[]> values) {
        if (tag == null) {
            return false;
        }
        byte[] bytes;
        try {
            bytes = B64D.decode(tag);
        } catch (IllegalArgumentException e) {
            return false;
        }
        return matches(bytes, input(entity, id, values)) || matches(bytes, legacyInput(entity, id, values));
    }

    private boolean matches(byte[] tag, byte[] input) {
        try {
            mac.verifyMac(tag, input);
            return true;
        } catch (GeneralSecurityException e) {
            return false;
        }
    }

    /**
     * Since 1.3 the id is written with its kind ({@code i:} integer, {@code u:} UUID, {@code s:} string, {@code o:}
     * other), so 1L and "1" no longer give the same tag. Widening an integer id (int to long) keeps tags valid.
     */
    private static byte[] input(String entity, Object id, List<byte[]> values) {
        requireId(entity, id);
        return build(Primitives.associatedData("row2", entity), kind(id) + ":" + id, values);
    }

    /** The format of tags written before 1.3, still accepted by {@link #verify}; rows move on their next update. */
    private static byte[] legacyInput(String entity, Object id, List<byte[]> values) {
        return build(Primitives.associatedData("row", entity), String.valueOf(id), values);
    }

    private static String kind(Object id) {
        if (id instanceof Byte || id instanceof Short || id instanceof Integer || id instanceof Long
                || id instanceof java.math.BigInteger) {
            return "i";
        }
        if (id instanceof java.util.UUID) {
            return "u";
        }
        if (id instanceof CharSequence) {
            return "s";
        }
        return "o";
    }

    private static void requireId(String entity, Object id) {
        if (id == null) {
            throw new CriptaException("Row tag for " + entity + " needs an id");
        }
    }

    private static byte[] build(byte[] domain, String id, List<byte[]> values) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.writeBytes(domain);
        field(out, id.getBytes(StandardCharsets.UTF_8));
        for (byte[] value : values) {
            field(out, value);
        }
        return out.toByteArray();
    }


    private static void field(ByteArrayOutputStream out, byte[] value) {
        out.writeBytes(ByteBuffer.allocate(4).putInt(value == null ? -1 : value.length).array());
        if (value != null) {
            out.writeBytes(value);
        }
    }

    @Override
    public String toString() {
        return "RowTagger[keys=hidden]";
    }
}
