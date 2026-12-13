package io.github.remixpc.cripta.hibernate;

import io.github.remixpc.cripta.CriptaException;
import org.hibernate.dialect.Dialect;
import org.hibernate.models.spi.MemberDetails;
import org.hibernate.type.descriptor.WrapperOptions;
import org.hibernate.type.descriptor.jdbc.JdbcType;
import org.hibernate.usertype.AnnotationBasedUserType;
import org.hibernate.usertype.UserTypeCreationContext;

import java.io.Serializable;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Types;
import java.util.Arrays;
import java.util.Objects;

/**
 * Hibernate type behind {@link Encrypted}. Encrypts on write, decrypts on read.
 *
 * <ul>
 *   <li>One instance per attribute (see the constructor).</li>
 *   <li>Dirty checking compares plaintext, so random IVs never cause phantom updates.</li>
 *   <li>{@link #disassemble} returns ciphertext, so a second-level cache never holds plaintext.</li>
 *   <li>Query parameters bound to a deterministic attribute are encrypted the same way, so {@code =} matches.</li>
 * </ul>
 */
public class EncryptedType implements AnnotationBasedUserType<Encrypted, Object> {
    private String context;
    private Codec codec;
    private Encrypted.Mode mode;

    /**
     * Hibernate calls this constructor first, so every {@code @Encrypted} attribute gets its own instance.
     * Without it Hibernate falls back to the bean container, and Spring's container hands out one shared instance,
     * which mixes up contexts and types between columns.
     */
    public EncryptedType(Encrypted annotation, UserTypeCreationContext creationContext) {
        initialize(annotation, creationContext);
    }

    EncryptedType(String context, Codec codec, Encrypted.Mode mode) {
        this.context = context;
        this.codec = codec;
        this.mode = mode;
    }

    @Override
    public void initialize(Encrypted annotation, UserTypeCreationContext creationContext) {
        MemberDetails member = creationContext.getMemberDetails();
        String where = member.getDeclaringType().getName() + "." + member.getName();
        String typeName = member.getType().getName();
        this.codec = Codec.forTypeName(typeName);
        if (codec == null) {
            throw new CriptaException("@Encrypted does not support " + typeName + " (" + where + ")");
        }
        this.mode = annotation.mode();
        if (mode == Encrypted.Mode.DETERMINISTIC && codec == Codec.BYTES) {
            throw new CriptaException("@Encrypted(mode = DETERMINISTIC) does not support byte[] (" + where + ")");
        }
        this.context = annotation.context().isBlank()
                ? simpleName(member.getDeclaringType().getName()) + "." + member.getName()
                : annotation.context();
    }

    static String simpleName(String className) {
        int cut = Math.max(className.lastIndexOf('.'), className.lastIndexOf('$'));
        return className.substring(cut + 1);
    }

    /** The context bound to every value of this attribute. */
    public String context() {
        return context;
    }

    private boolean binary() {
        return codec == Codec.BYTES;
    }

    @Override
    public int getSqlType() {
        return binary() ? Types.VARBINARY : Types.VARCHAR;
    }

    @Override
    @SuppressWarnings("unchecked")
    public Class<Object> returnedClass() {
        return (Class<Object>) codec.javaClass;
    }

    @Override
    public Object nullSafeGet(ResultSet rs, int position, WrapperOptions options) throws SQLException {
        return binary() ? decrypt(rs.getBytes(position)) : decrypt(rs.getString(position));
    }

    @Override
    public void nullSafeSet(PreparedStatement st, Object value, int index, WrapperOptions options)
            throws SQLException {
        if (value == null) {
            st.setNull(index, getSqlType());
        } else if (binary()) {
            st.setBytes(index, (byte[]) encrypt(value));
        } else {
            st.setString(index, (String) encrypt(value));
        }
    }

    private Object encrypt(Object plaintext) {
        if (binary()) {
            return CriptaRegistry.fieldCipher().encryptBytes((byte[]) plaintext, context);
        }
        String text = codec.toText(plaintext);
        return mode == Encrypted.Mode.DETERMINISTIC
                ? CriptaRegistry.deterministicCipher().encrypt(text, context)
                : CriptaRegistry.fieldCipher().encrypt(text, context);
    }

    private Object decrypt(Object stored) {
        if (binary()) {
            return CriptaRegistry.fieldCipher().decryptBytes((byte[]) stored, context);
        }
        String text = mode == Encrypted.Mode.DETERMINISTIC
                ? CriptaRegistry.deterministicCipher().decrypt((String) stored, context)
                : CriptaRegistry.fieldCipher().decrypt((String) stored, context);
        return codec.fromText(text);
    }

    @Override
    public boolean equals(Object x, Object y) {
        if (x instanceof java.math.BigDecimal a && y instanceof java.math.BigDecimal b) {
            return a.compareTo(b) == 0;
        }
        return Objects.deepEquals(x, y);
    }

    @Override
    public int hashCode(Object x) {
        if (x instanceof java.math.BigDecimal d) {
            return d.stripTrailingZeros().hashCode();
        }
        return x instanceof byte[] bytes ? Arrays.hashCode(bytes) : Objects.hashCode(x);
    }

    @Override
    public Object deepCopy(Object value) {
        return value instanceof byte[] bytes ? bytes.clone() : value;
    }

    @Override
    public boolean isMutable() {
        return binary();
    }

    /** Ciphertext, never plaintext, goes to the second-level cache. */
    @Override
    public Serializable disassemble(Object value) {
        return value == null ? null : (Serializable) encrypt(value);
    }

    @Override
    public Object assemble(Serializable cached, Object owner) {
        return cached == null ? null : decrypt(cached);
    }

    @Override
    public long getDefaultSqlLength(Dialect dialect, JdbcType jdbcType) {
        return 1024;
    }
}
