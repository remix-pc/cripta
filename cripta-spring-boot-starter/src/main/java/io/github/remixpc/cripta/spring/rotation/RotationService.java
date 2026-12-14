package io.github.remixpc.cripta.spring.rotation;

import io.github.remixpc.cripta.ColumnMigrator;
import io.github.remixpc.cripta.KeyProvider;
import io.github.remixpc.cripta.Purpose;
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
    private final AtomicReference<JobState> job = new AtomicReference<>(new JobState("idle", null, null, Map.of()));

    public RotationService(ColumnMigrator migrator, KeyProvider keys, CriptaProperties.RotationSettings settings,
                           Clock clock) {
        this.migrator = migrator;
        this.keys = keys;
        this.settings = settings;
        this.clock = clock;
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

    /** Starts re-encrypting every column in a background thread. Returns false if a job is already running. */
    public boolean startReencrypt() {
        JobState current = job.get();
        if ("running".equals(current.state())) {
            return false;
        }
        Map<String, ColumnProgress> progress = new ConcurrentHashMap<>();
        List<EncryptedColumn> columns = columns();
        columns.forEach(c -> progress.put(c.table() + "." + c.column(), new ColumnProgress("pending", 0, 0, 0, null)));
        JobState running = new JobState("running", clock.instant(), null, progress);
        if (!job.compareAndSet(current, running)) {
            return false;
        }
        Thread.ofVirtual().name("cripta-reencrypt").start(() -> run(columns, progress, running));
        return true;
    }

    private void run(List<EncryptedColumn> columns, Map<String, ColumnProgress> progress, JobState running) {
        boolean failed = false;
        for (EncryptedColumn column : columns) {
            String key = column.table() + "." + column.column();
            progress.put(key, new ColumnProgress("running", 0, 0, 0, null));
            try {
                ColumnMigrator.Result result = migrator.reencrypt(column.reencryptSpec(settings.isFromPlaintext()),
                        soFar -> {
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
        job.set(new JobState(failed ? "failed" : "done", running.startedAt(), clock.instant(), Map.copyOf(progress)));
    }
}
