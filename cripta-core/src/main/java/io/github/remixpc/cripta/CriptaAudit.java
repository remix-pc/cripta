package io.github.remixpc.cripta;

import java.time.Instant;
import java.util.List;
import java.util.function.Supplier;

/**
 * Access audit for encrypted data: who read or wrote which encrypted fields of which row, and when. Events never
 * carry values. Off until a sink is set; the Spring Boot starter sets one with {@code cripta.audit.enabled=true}.
 *
 * <p>With Hibernate, one event is sent per entity loaded, inserted, updated (only when an encrypted field changed)
 * or deleted, if the entity has {@code @Encrypted} fields. Loading 10,000 rows sends 10,000 events: aggregate or
 * sample in the sink if that is too many.
 */
@io.github.remixpc.cripta.Experimental
public final class CriptaAudit {
    /** One access. {@code fields} are the encrypted fields involved; {@code principal} and {@code tenant} may be null. */
    public static final class AccessEvent {
        private final transient Instant at;
        private final Action action;
        private final String entity;
        private final List<String> fields;
        private final transient String id;
        private final transient String tenant;
        private final transient String principal;

        public AccessEvent(Instant at, Action action, String entity, String id, List<String> fields, String tenant,
                           String principal) {
            this.at = at;
            this.action = action;
            this.entity = entity;
            this.fields = List.copyOf(fields);
            this.id = id;
            this.tenant = tenant;
            this.principal = principal;
        }

        public Instant at() { return at; }
        public Action action() { return action; }
        public String entity() { return entity; }
        public List<String> fields() { return fields; }
        public String id() { return id; }
        public String tenant() { return tenant; }
        public String principal() { return principal; }

        @Override
        public String toString() {
            return "AccessEvent[action=" + action + ", identifiers=REDACTED]";
        }
    }

    public enum Action { READ, INSERT, UPDATE, DELETE }

    /** Receives audit events. Must be fast and must not throw; exceptions are swallowed. */
    @FunctionalInterface
    public interface Sink {
        void record(AccessEvent event);
    }

    private static volatile Sink sink;
    private static volatile Supplier<String> principal = () -> null;

    private CriptaAudit() {
    }

    /** Sets where events go; null turns auditing off. */
    public static void setSink(Sink newSink) {
        sink = newSink;
    }

    /** How to find who is acting (e.g. the logged-in user); null restores "unknown". */
    public static void setPrincipal(Supplier<String> newPrincipal) {
        principal = newPrincipal == null ? () -> null : newPrincipal;
    }

    public static boolean enabled() {
        return sink != null;
    }

    /** Sends an event, filling in the time and principal. Does nothing when auditing is off. */
    public static void record(Action action, String entity, Object id, List<String> fields, String tenant) {
        Sink current = sink;
        if (current == null) {
            return;
        }
        try {
            current.record(new AccessEvent(Instant.now(), action, entity, id == null ? null : String.valueOf(id),
                    List.copyOf(fields), tenant, principal.get()));
        } catch (RuntimeException ignored) {
            // auditing must never break data access
        }
    }
}
