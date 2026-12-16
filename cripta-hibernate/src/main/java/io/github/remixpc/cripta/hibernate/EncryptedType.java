package io.github.remixpc.cripta.hibernate;

import io.github.remixpc.cripta.CriptaException;
import io.github.remixpc.cripta.CriptaTenant;
import io.github.remixpc.cripta.TenantCipher;
import org.hibernate.dialect.Dialect;
import org.hibernate.engine.spi.SharedSessionContractImplementor;
import org.hibernate.models.spi.MemberDetails;
import org.hibernate.type.descriptor.WrapperOptions;
import org.hibernate.type.descriptor.jdbc.JdbcType;
import org.hibernate.usertype.AnnotationBasedUserType;
import org.hibernate.usertype.UserTypeCreationContext;

import java.io.Serializable;
import java.lang.reflect.Field;
import java.lang.reflect.Type;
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
 *   <li>Complex types (records, objects, collections) are stored as encrypted JSON.</li>
 *   <li>With a {@link TenantCipher} registered, randomized values use the current tenant's key.</li>
 * </ul>
 */
public class EncryptedType implements AnnotationBasedUserType<Encrypted, Object> {
    static final String CACHE = "#l2-cache";
    private String context;
    private Codec codec;
    private Encrypted.Mode mode;
    /** Set for complex types stored as JSON; null otherwise. */
    private Type jsonType;
    private Class<?> jsonClass;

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
        this.mode = annotation.mode();
        if (codec == null) {
            Field field = field(member.getDeclaringType().getName(), member.getName(), where);
            if (field.getType().isPrimitive()) {
                throw new CriptaException("@Encrypted does not support " + typeName + " (" + where + ")");
            }
            this.jsonType = field.getGenericType();
            this.jsonClass = field.getType();
            this.codec = Codec.STRING;
        }
        if (mode == Encrypted.Mode.DETERMINISTIC && (codec == Codec.BYTES || jsonType != null)) {
            throw new CriptaException("@Encrypted(mode = DETERMINISTIC) supports simple types only (" + where + ")");
        }
        this.context = annotation.context().isBlank()
                ? simpleName(member.getDeclaringType().getName()) + "." + member.getName()
                : annotation.context();
    }

    private static Field field(String className, String name, String where) {
        try {
            Class<?> type = Class.forName(className, false, Thread.currentThread().getContextClassLoader());
            for (Class<?> c = type; c != null && c != Object.class; c = c.getSuperclass()) {
                try {
                    return c.getDeclaredField(name);
                } catch (NoSuchFieldException ignored) {
                    // superclass
                }
            }
        } catch (ClassNotFoundException e) {
            throw new CriptaException("Cannot load " + className, e);
        }
        throw new CriptaException("@Encrypted on complex types needs field access (" + where + ")");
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
        return (Class<Object>) (jsonClass != null ? jsonClass : codec.javaClass);
    }

    @Override
    public Object nullSafeGet(ResultSet rs, int position, WrapperOptions options) throws SQLException {
        Object stored = binary() ? rs.getBytes(position) : rs.getString(position);
        return stored == null ? null : decrypt(stored, options);
    }

    @Override
    public void nullSafeSet(PreparedStatement st, Object value, int index, WrapperOptions options)
            throws SQLException {
        if (value == null) {
            st.setNull(index, getSqlType());
        } else if (binary()) {
            st.setBytes(index, (byte[]) encrypt(value, options));
        } else {
            st.setString(index, (String) encrypt(value, options));
        }
    }

    private String toText(Object value) {
        return jsonType != null ? CriptaRegistry.json().write(value) : codec.toText(value);
    }

    private Object fromText(String text) {
        return jsonType != null ? CriptaRegistry.json().read(text, jsonType) : codec.fromText(text);
    }

    /** Tenant for this operation: Hibernate's session tenant, else {@link CriptaTenant#current()}. */
    private static String tenant(WrapperOptions options) {
        SharedSessionContractImplementor session = options == null ? null : options.getSession();
        Object id = session == null ? null : session.getTenantIdentifierValue();
        String tenant = id != null ? String.valueOf(id) : CriptaTenant.current();
        if (tenant == null) {
            throw new CriptaException("No current tenant. Use Hibernate multi-tenancy, CriptaTenant.run(...) or a "
                    + "TenantResolver bean.");
        }
        return tenant;
    }

    private Object encrypt(Object plaintext, WrapperOptions options) {
        TenantCipher tenants = CriptaRegistry.tenantCipher();
        if (mode == Encrypted.Mode.DETERMINISTIC) {
            return CriptaRegistry.deterministicCipher().encrypt(toText(plaintext), context);
        }
        if (tenants != null) {
            String tenant = tenant(options);
            return binary() ? tenants.encryptBytes(tenant, (byte[]) plaintext, context)
                    : tenants.encrypt(tenant, toText(plaintext), context);
        }
        return binary() ? CriptaRegistry.fieldCipher().encryptBytes((byte[]) plaintext, context)
                : CriptaRegistry.fieldCipher().encrypt(toText(plaintext), context);
    }

    private Object decrypt(Object stored, WrapperOptions options) {
        if (mode == Encrypted.Mode.DETERMINISTIC) {
            return fromText(CriptaRegistry.deterministicCipher().decrypt((String) stored, context));
        }
        if (tenantStrict() && !(binary() ? TenantCipher.isTenantValue((byte[]) stored)
                : TenantCipher.isTenantValue((String) stored))) {
            throw new CriptaException("Value for context '" + context + "' is not under a tenant key "
                    + "(cripta.tenants.strict is on)");
        }
        if (binary()) {
            byte[] bytes = (byte[]) stored;
            if (TenantCipher.isTenantValue(bytes)) {
                return requireTenants().decryptBytes(tenant(options), bytes, context);
            }
            byte[] plain = CriptaRegistry.fieldCipher().decryptBytes(bytes, context);
            appKeyFallback();
            return plain;
        }
        String text = (String) stored;
        if (TenantCipher.isTenantValue(text)) {
            return fromText(requireTenants().decrypt(tenant(options), text, context));
        }
        String plain = CriptaRegistry.fieldCipher().decrypt(text, context);
        appKeyFallback();
        return fromText(plain);
    }

    private static final System.Logger LOG = System.getLogger(EncryptedType.class.getName());
    private static final java.util.Set<String> APP_KEY_FALLBACKS = java.util.concurrent.ConcurrentHashMap.newKeySet();

    /**
     * With tenant keys on and strict mode off, a value under the application key decrypts for any tenant, so it could
     * have been moved from another tenant's row. Warn once per context: while this shows up, strict mode would
     * reject existing rows; once the column is re-encrypted under tenant keys, turn strict mode on.
     */
    private void appKeyFallback() {
        if (CriptaRegistry.tenantCipher() != null && APP_KEY_FALLBACKS.add(context)) {
            LOG.log(System.Logger.Level.WARNING, "cripta: {0} holds values under the application key, not a tenant"
                    + " key; they are readable by any tenant. Re-encrypt them under tenant keys, then set"
                    + " cripta.tenants.strict=true.", context);
        }
    }

    /** Contexts where an application-key value was read while tenant keys were on (for tests and diagnostics). */
    static java.util.Set<String> appKeyFallbackContexts() {
        return java.util.Set.copyOf(APP_KEY_FALLBACKS);
    }

    private static boolean tenantStrict() {
        return CriptaRegistry.tenantCipher() != null && CriptaRegistry.tenantStrict();
    }

    private static TenantCipher requireTenants() {
        TenantCipher tenants = CriptaRegistry.tenantCipher();
        if (tenants == null) {
            throw new CriptaException("Found a tenant-encrypted value but tenant keys are not configured");
        }
        return tenants;
    }

    @Override
    public boolean equals(Object x, Object y) {
        if (x == y) {
            return true;
        }
        if (x == null || y == null) {
            return false;
        }
        if (jsonType != null) {
            return toText(x).equals(toText(y));
        }
        if (x instanceof java.math.BigDecimal a && y instanceof java.math.BigDecimal b) {
            return a.compareTo(b) == 0;
        }
        return Objects.deepEquals(x, y);
    }

    @Override
    public int hashCode(Object x) {
        if (x == null) {
            return 0;
        }
        if (jsonType != null) {
            return toText(x).hashCode();
        }
        if (x instanceof java.math.BigDecimal d) {
            return d.stripTrailingZeros().hashCode();
        }
        return x instanceof byte[] bytes ? Arrays.hashCode(bytes) : Objects.hashCode(x);
    }

    @Override
    public Object deepCopy(Object value) {
        if (value == null) {
            return null;
        }
        if (jsonType != null) {
            return fromText(toText(value));
        }
        return value instanceof byte[] bytes ? bytes.clone() : value;
    }

    @Override
    public boolean isMutable() {
        return binary() || jsonType != null;
    }

    /**
     * Ciphertext, never plaintext, goes to the second-level cache. Cache entries use the application key (the cache
     * has no session, so it has no tenant) and a context of their own, so a value copied from the cache into the
     * column does not decrypt.
     */
    @Override
    public Serializable disassemble(Object value) {
        if (value == null) {
            return null;
        }
        return binary() ? CriptaRegistry.fieldCipher().encryptBytes((byte[]) value, context + CACHE)
                : CriptaRegistry.fieldCipher().encrypt(toText(value), context + CACHE);
    }

    @Override
    public Object assemble(Serializable cached, Object owner) {
        if (cached == null) {
            return null;
        }
        return binary() ? CriptaRegistry.fieldCipher().decryptBytes((byte[]) cached, context + CACHE)
                : fromText(CriptaRegistry.fieldCipher().decrypt((String) cached, context + CACHE));
    }

    @Override
    public long getDefaultSqlLength(Dialect dialect, JdbcType jdbcType) {
        return jsonType != null ? 4000 : 1024;
    }
}
