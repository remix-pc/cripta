package io.github.remixpc.cripta.spring.rotation;

import io.github.remixpc.cripta.ColumnMigrator;
import io.github.remixpc.cripta.KeyProvider;
import io.github.remixpc.cripta.Purpose;
import io.github.remixpc.cripta.SubjectCipher;
import io.github.remixpc.cripta.TenantCipher;
import io.github.remixpc.cripta.hibernate.CriptaRegistry;
import io.github.remixpc.cripta.hibernate.Encrypted;
import io.github.remixpc.cripta.hibernate.EncryptedColumn;
import io.github.remixpc.cripta.spring.CriptaProperties;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.time.Clock;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicReference;

/**
 * Shows where every {@code @Encrypted} column stands after a key rotation and re-encrypts them in the background,
 * batch by batch with a pause, while the application keeps running. Rows the application changes meanwhile are
 * skipped, never overwritten. Running it on several instances at once is safe but wasteful.
 */
@io.github.remixpc.cripta.Experimental
public class RotationService {
    private static final Logger log = LoggerFactory.getLogger(RotationService.class);

    /** Progress of one column in the current or last job. */
    public record ColumnProgress(String state, long scanned, long updated, long skipped, String error) {
    }

    /** The current or last job. */
    public record JobState(String state, Instant startedAt, Instant finishedAt, Map<String, ColumnProgress> columns) {
    }

    private record CachedStatus(Map<String, Object> status, Instant at) {
    }

    private final ColumnMigrator migrator;
    private final KeyProvider keys;
    private final CriptaProperties.RotationSettings settings;
    private final Clock clock;
    private final Map<String, CachedStatus> statusCache = new ConcurrentHashMap<>();
    private TenantCipher tenants;
    private SubjectCipher subjects;
    private final AtomicReference<JobState> job = new AtomicReference<>(new JobState("idle", null, null, Map.of()));

    public RotationService(ColumnMigrator migrator, KeyProvider keys, CriptaProperties.RotationSettings settings,
                           Clock clock) {
        this.migrator = migrator;
        this.keys = keys;
        this.settings = settings;
        this.clock = clock;
    }

    /** Tenant and subject keys to re-wrap after an AEAD rotation, and tenant keys to rotate. Both optional. */
    public RotationService ownerKeys(TenantCipher tenants, SubjectCipher subjects) {
        this.tenants = tenants;
        this.subjects = subjects;
        return this;
    }

    /** Tenant and subject keys wrapped with the current application AEAD key, and with older ones. */
    public Map<String, Object> ownerKeyStatus() {
        Map<String, Object> result = new LinkedHashMap<>();
        try {
            if (tenants != null) {
                result.put("tenantKeys", tenants.keyWrapStatus());
            }
            if (subjects != null) {
                result.put("subjectKeys", subjects.keyWrapStatus());
            }
        } catch (RuntimeException e) {
            result.put("error", e.getMessage());
        }
        return result;
    }

    /** Columns this service can handle: deterministic ones need the DAEAD keyset. */
    public List<EncryptedColumn> columns() {
        return CriptaRegistry.encryptedColumns().stream()
                .filter(c -> c.mode() != Encrypted.Mode.DETERMINISTIC || keys.has(Purpose.DAEAD))
                .toList();
    }

    /** Key ids of each configured keyset. */
    public Map<String, Object> keysets() {
        Map<String, Object> result = new LinkedHashMap<>();
        for (Purpose p : Purpose.values()) {
            if (keys.has(p)) {
                var handle = keys.keyset(p);
                result.put(p.name().toLowerCase(), Map.of("keys", handle.size(), "primaryKeyId", handle.getPrimary().getId()));
            }
        }
        return result;
    }

    /** Values on the primary key, on older keys and in plaintext, per column. Scans are cached. */
    public List<Map<String, Object>> columnStatus() {
        List<Map<String, Object>> result = new ArrayList<>();
        for (EncryptedColumn column : columns()) {
            String key = column.table() + "." + column.column();
            CachedStatus cached = statusCache.get(key);
            if (cached == null || cached.at().plus(settings.getStatusCacheTtl()).isBefore(clock.instant())) {
                Map<String, Object> status = new LinkedHashMap<>();
                status.put("table", column.table());
                status.put("column", column.column());
                status.put("mode", column.mode().name().toLowerCase());
                try {
                    var s = migrator.status(column.reencryptSpec(true));
                    status.put("values", s.values());
                    status.put("onPrimaryKey", s.onPrimaryKey());
                    status.put("onOlderKeys", s.onOlderKeys());
                    status.put("plaintext", s.plaintext());
                    status.put("ownKeys", s.ownKeys());
                    status.put("upToDate", s.upToDate());
                } catch (Exception e) {
                    status.put("error", e.getMessage());
                }
                cached = new CachedStatus(status, clock.instant());
                statusCache.put(key, cached);
            }
            result.add(cached.status());
        }
        return result;
    }

    public JobState job() {
        return job.get();
    }

    /**
     * Starts re-encrypting every column in a background thread, then re-wraps tenant and subject keys with the
     * current AEAD key. Returns false if a job is already running.
     */
    public boolean startReencrypt() {
        return start(columns(), (column, listener) ->
                migrator.reencrypt(column.reencryptSpec(settings.isFromPlaintext()), listener), true);
    }

    /**
     * Gives the tenant a new key now, then re-encrypts that tenant's rows in the background, in every column whose
     * entity has a tenant column ({@code @TenantId} or {@code @TenantColumn}). Returns false if a job is running.
     */
    public boolean startTenantRotation(String tenant) {
        if (tenants == null) {
            throw new IllegalStateException("Tenant keys are not enabled (cripta.tenants.enabled)");
        }
        if ("running".equals(job.get().state())) {
            return false;
        }
        tenants.rotate(tenant);
        List<EncryptedColumn> withTenant = columns().stream()
                .filter(c -> c.tenantColumn() != null && c.mode() != Encrypted.Mode.DETERMINISTIC).toList();
        return start(withTenant, (column, listener) -> migrator.reencryptTenantValues(column.reencryptSpec(false),
                column.tenantColumn(), tenant, tenants, listener), false);
    }

    @FunctionalInterface
    private interface ColumnWork {
        ColumnMigrator.Result run(EncryptedColumn column, ColumnMigrator.BatchListener listener) throws Exception;
    }

    private boolean start(List<EncryptedColumn> columns, ColumnWork work, boolean rewrap) {
        JobState current = job.get();
        if ("running".equals(current.state())) {
            return false;
        }
        Map<String, ColumnProgress> progress = new ConcurrentHashMap<>();
        columns.forEach(c -> progress.put(c.table() + "." + c.column(), new ColumnProgress("pending", 0, 0, 0, null)));
        JobState running = new JobState("running", clock.instant(), null, progress);
        if (!job.compareAndSet(current, running)) {
            return false;
        }
        Thread.ofVirtual().name("cripta-reencrypt").start(() -> run(columns, work, rewrap, progress, running));
        return true;
    }

    private void run(List<EncryptedColumn> columns, ColumnWork work, boolean rewrap, Map<String, ColumnProgress> progress,
                     JobState running) {
        boolean failed = false;
        for (EncryptedColumn column : columns) {
            String key = column.table() + "." + column.column();
            progress.put(key, new ColumnProgress("running", 0, 0, 0, null));
            try {
                ColumnMigrator.Result result = work.run(column, soFar -> {
                            progress.put(key, new ColumnProgress("running", soFar.scanned(), soFar.updated(),
                                    soFar.skipped(), null));
                            Thread.sleep(settings.getPause());
                        });
                progress.put(key, new ColumnProgress("done", result.scanned(), result.updated(), result.skipped(), null));
                log.info("cripta: re-encrypted {} ({} scanned, {} updated, {} skipped)", key, result.scanned(),
                        result.updated(), result.skipped());
            } catch (Exception e) {
                failed = true;
                progress.put(key, new ColumnProgress("failed", 0, 0, 0, e.getMessage()));
                log.warn("cripta: re-encryption of {} failed: {}", key, e.getMessage());
            }
            statusCache.remove(key);
        }
        if (rewrap && !failed) {
            failed = !rewrapOwnerKeys(progress);
        }
        job.set(new JobState(failed ? "failed" : "done", running.startedAt(), clock.instant(), Map.copyOf(progress)));
    }

    private boolean rewrapOwnerKeys(Map<String, ColumnProgress> progress) {
        try {
            if (tenants != null) {
                long n = tenants.rewrapKeys();
                progress.put("tenant keys", new ColumnProgress("done", n, n, 0, null));
            }
            if (subjects != null) {
                long n = subjects.rewrapKeys();
                progress.put("subject keys", new ColumnProgress("done", n, n, 0, null));
            }
            return true;
        } catch (RuntimeException e) {
            progress.put("owner keys", new ColumnProgress("failed", 0, 0, 0, e.getMessage()));
            log.warn("cripta: re-wrapping tenant/subject keys failed: {}", e.getMessage());
            return false;
        }
    }
}
