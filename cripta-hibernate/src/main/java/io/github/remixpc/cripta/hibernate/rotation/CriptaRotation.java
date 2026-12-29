package io.github.remixpc.cripta.hibernate.rotation;

import io.github.remixpc.cripta.ColumnMigrator;
import io.github.remixpc.cripta.KeyProvider;
import io.github.remixpc.cripta.Purpose;
import io.github.remixpc.cripta.SubjectCipher;
import io.github.remixpc.cripta.TenantCipher;
import io.github.remixpc.cripta.hibernate.CriptaRegistry;
import io.github.remixpc.cripta.hibernate.Encrypted;
import io.github.remixpc.cripta.hibernate.EncryptedColumn;
import io.github.remixpc.cripta.hibernate.IndexColumn;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Function;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicReference;

/**
 * Shows where every {@code @Encrypted} column stands after a key rotation and re-encrypts them in the background,
 * batch by batch with a pause, while the application keeps running. Rows the application changes meanwhile are
 * skipped, never overwritten. Running it on several instances at once is safe but wasteful.
 */
@io.github.remixpc.cripta.Experimental
public class CriptaRotation {
    private static final System.Logger log = System.getLogger(CriptaRotation.class.getName());

    /**
     * How jobs run.
     *
     * @param pause          pause between batches, to spare the database
     * @param fromPlaintext  also encrypt values still in plaintext (migrating an existing column)
     * @param statusCacheTtl how long a column scan is reused by {@link #columnStatus()}
     */
    public record Settings(Duration pause, boolean fromPlaintext, Duration statusCacheTtl) {
        public static final Settings DEFAULTS = new Settings(Duration.ofMillis(100), false, Duration.ofMinutes(5));
    }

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
    private final Settings settings;
    private final Clock clock;
    private final Map<String, CachedStatus> statusCache = new ConcurrentHashMap<>();
    private TenantCipher tenants;
    private SubjectCipher subjects;
    private final AtomicReference<JobState> job = new AtomicReference<>(new JobState("idle", null, null, Map.of()));

    public CriptaRotation(ColumnMigrator migrator, KeyProvider keys, Settings settings,
                           Clock clock) {
        this.migrator = migrator;
        this.keys = keys;
        this.settings = settings;
        this.clock = clock;
    }

    /** Tenant and subject keys to re-wrap after an AEAD rotation, and tenant keys to rotate. Both optional. */
    public CriptaRotation ownerKeys(TenantCipher tenants, SubjectCipher subjects) {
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
            result.put("error", "Rotation operation failed");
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
            if (cached == null || cached.at().plus(settings.statusCacheTtl()).isBefore(clock.instant())) {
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
                    status.put("error", "Rotation operation failed");
                }
                cached = new CachedStatus(status, clock.instant());
                statusCache.put(key, cached);
            }
            result.add(cached.status());
        }
        return result;
    }

    /** Forgets cached column scans, so the next {@link #columnStatus()} scans again. */
    public void refreshStatus() {
        statusCache.clear();
    }

    /** The current or last job. */
    public JobState job() {
        return job.get();
    }

    /**
     * Starts re-encrypting every column in a background thread, then re-wraps tenant and subject keys with the
     * current AEAD key. Returns false if a job is already running.
     */
    public boolean startReencrypt() {
        return start(columns(), CriptaRotation::columnKey, (column, listener) ->
                migrator.reencrypt(column.reencryptSpec(settings.fromPlaintext()), listener), true, "reencrypt");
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
        return start(withTenant, CriptaRotation::columnKey, (column, listener) -> migrator.reencryptTenantValues(
                column.reencryptSpec(false), column.tenantColumn(), tenant, tenants, listener), false, "tenant-rotation");
    }

    /** Blind and search indexes this service can recompute: needs the MAC keyset, and DAEAD for deterministic sources. */
    public List<IndexColumn> indexes() {
        if (!keys.has(Purpose.MAC)) {
            return List.of();
        }
        return CriptaRegistry.indexColumns().stream()
                .filter(i -> i.sourceMode() != Encrypted.Mode.DETERMINISTIC || keys.has(Purpose.DAEAD))
                .toList();
    }

    /** The indexes, as shown by the endpoint. */
    public List<Map<String, Object>> indexStatus() {
        List<Map<String, Object>> result = new ArrayList<>();
        for (IndexColumn i : indexes()) {
            Map<String, Object> status = new LinkedHashMap<>();
            status.put("table", i.table());
            status.put("column", i.indexColumn());
            status.put("kind", i.search() ? "search" : "blind");
            status.put("source", i.sourceColumn());
            result.add(status);
        }
        return result;
    }

    /**
     * Starts recomputing every blind and search index from its encrypted source in a background thread, with the
     * current MAC primary key: run it after rotating the MAC keyset. Rows the application changes meanwhile are
     * skipped, never overwritten; they get fresh indexes when they are saved. Returns false if a job is running.
     */
    public boolean startReindex() {
        return start(indexes(), CriptaRotation::indexKey, (index, listener) ->
                index.reindex(migrator, tenants, listener), false, "reindex");
    }

    @FunctionalInterface
    private interface ColumnWork<T> {
        ColumnMigrator.Result run(T item, ColumnMigrator.BatchListener listener) throws Exception;
    }

    private static String columnKey(EncryptedColumn c) {
        return c.table() + "." + c.column();
    }

    private static String indexKey(IndexColumn c) {
        return c.table() + "." + c.indexColumn();
    }

    private <T> boolean start(List<T> columns, Function<T, String> keyOf, ColumnWork<T> work, boolean rewrap,
                              String verb) {
        JobState current = job.get();
        if ("running".equals(current.state())) {
            return false;
        }
        Map<String, ColumnProgress> progress = new ConcurrentHashMap<>();
        columns.forEach(c -> progress.put(keyOf.apply(c), new ColumnProgress("pending", 0, 0, 0, null)));
        JobState running = new JobState("running", clock.instant(), null, progress);
        if (!job.compareAndSet(current, running)) {
            return false;
        }
        Thread.ofVirtual().name("cripta-" + verb).start(() -> run(columns, keyOf, work, rewrap, verb, progress, running));
        return true;
    }

    private <T> void run(List<T> columns, Function<T, String> keyOf, ColumnWork<T> work, boolean rewrap, String verb,
                         Map<String, ColumnProgress> progress, JobState running) {
        boolean failed = false;
        for (T column : columns) {
            String key = keyOf.apply(column);
            progress.put(key, new ColumnProgress("running", 0, 0, 0, null));
            try {
                ColumnMigrator.Result result = work.run(column, soFar -> {
                            progress.put(key, new ColumnProgress("running", soFar.scanned(), soFar.updated(),
                                    soFar.skipped(), null));
                            Thread.sleep(settings.pause());
                        });
                progress.put(key, new ColumnProgress("done", result.scanned(), result.updated(), result.skipped(), null));
                log.log(System.Logger.Level.INFO, "cripta: {0} {1} ({2} scanned, {3} updated, {4} skipped)", verb, key, result.scanned(),
                        result.updated(), result.skipped());
            } catch (Exception e) {
                failed = true;
                progress.put(key, new ColumnProgress("failed", 0, 0, 0, "Rotation operation failed"));
                log.log(System.Logger.Level.WARNING, "cripta: {0} of {1} failed: {2}", verb, key, "Rotation operation failed");
            }
            statusCache.remove(key);
        }
        if (rewrap && !failed) {
            failed = !rewrapOwnerKeys(progress);
        }
        job.set(new JobState(failed ? "failed" : "done", running.startedAt(), clock.instant(), Map.copyOf(progress)));
    }

    /** Tenant and subject keys are re-wrapped independently: a failure in one does not skip the other. */
    boolean rewrapOwnerKeys(Map<String, ColumnProgress> progress) {
        boolean ok = true;
        if (tenants != null) {
            ok &= rewrap("tenant keys", tenants::rewrapKeys, progress);
        }
        if (subjects != null) {
            ok &= rewrap("subject keys", subjects::rewrapKeys, progress);
        }
        return ok;
    }

    private boolean rewrap(String name, java.util.function.LongSupplier rewrapKeys,
                           Map<String, ColumnProgress> progress) {
        try {
            long n = rewrapKeys.getAsLong();
            progress.put(name, new ColumnProgress("done", n, n, 0, null));
            return true;
        } catch (RuntimeException e) {
            progress.put(name, new ColumnProgress("failed", 0, 0, 0, "Rotation operation failed"));
            log.log(System.Logger.Level.WARNING, "cripta: re-wrapping " + name + " failed: {0}", "Rotation operation failed");
            return false;
        }
    }
}
