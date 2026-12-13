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
 * </ul>
 */
public class EncryptedType implements AnnotationBasedUserType<Encrypted, Object> {
    private String context;
    private boolean binary;

    /**
     * Hibernate calls this constructor first, so every {@code @Encrypted} attribute gets its own instance.
     * Without it Hibernate falls back to the bean container, and Spring's container hands out one shared instance,
     * which mixes up contexts and types between columns.
     */
    public EncryptedType(Encrypted annotation, UserTypeCreationContext creationContext) {
        initialize(annotation, creationContext);
    }

    EncryptedType(String context, boolean binary) {
        this.context = context;
        this.binary = binary;
    }

    @Override
    public void initialize(Encrypted annotation, UserTypeCreationContext creationContext) {
        MemberDetails member = creationContext.getMemberDetails();
        this.binary = isByteArray(member);
        this.context = annotation.context().isBlank()
                ? simpleName(member.getDeclaringType().getName()) + "." + member.getName()
                : annotation.context();
    }

    private static boolean isByteArray(MemberDetails member) {
        String typeName = member.getType().getName();
        if ("byte[]".equals(typeName) || "[B".equals(typeName)) {
            return true;
        }
        if (String.class.getName().equals(typeName)) {
            return false;
        }
        throw new CriptaException("@Encrypted supports String and byte[] only, but "
                + member.getDeclaringType().getName() + "." + member.getName() + " is " + typeName);
    }

    private static String simpleName(String className) {
        int cut = Math.max(className.lastIndexOf('.'), className.lastIndexOf('$'));
        return className.substring(cut + 1);
    }

    /** The context bound to every value of this attribute. */
    public String context() {
        return context;
    }

    @Override
    public int getSqlType() {
        return binary ? Types.VARBINARY : Types.VARCHAR;
    }

    @Override
    @SuppressWarnings({"unchecked", "rawtypes"})
    public Class<Object> returnedClass() {
        return (Class) (binary ? byte[].class : String.class);
    }

    @Override
    public Object nullSafeGet(ResultSet rs, int position, WrapperOptions options) throws SQLException {
        return binary ? decrypt(rs.getBytes(position)) : decrypt(rs.getString(position));
    }

    @Override
    public void nullSafeSet(PreparedStatement st, Object value, int index, WrapperOptions options)
            throws SQLException {
        if (value == null) {
            st.setNull(index, getSqlType());
        } else if (binary) {
            st.setBytes(index, (byte[]) encrypt(value));
        } else {
            st.setString(index, (String) encrypt(value));
        }
    }

    private Object encrypt(Object plaintext) {
        return binary
                ? CriptaRegistry.cipher().encryptBytes((byte[]) plaintext, context)
                : CriptaRegistry.cipher().encrypt((String) plaintext, context);
    }

    private Object decrypt(Object stored) {
        return binary
                ? CriptaRegistry.cipher().decryptBytes((byte[]) stored, context)
                : CriptaRegistry.cipher().decrypt((String) stored, context);
    }

    @Override
    public boolean equals(Object x, Object y) {
        return Objects.deepEquals(x, y);
    }

    @Override
    public int hashCode(Object x) {
        return x instanceof byte[] bytes ? Arrays.hashCode(bytes) : Objects.hashCode(x);
    }

    @Override
    public Object deepCopy(Object value) {
        return value instanceof byte[] bytes ? bytes.clone() : value;
    }

    @Override
    public boolean isMutable() {
        return binary;
    }

    /** Ciphertext, never plaintext, goes to the second-level cache. */
    @Override
    public Serializable disassemble(Object value) {
        return (Serializable) encrypt(value);
    }

    @Override
    public Object assemble(Serializable cached, Object owner) {
        return decrypt(cached);
    }

    @Override
    public long getDefaultSqlLength(Dialect dialect, JdbcType jdbcType) {
        return 1024;
    }
}
