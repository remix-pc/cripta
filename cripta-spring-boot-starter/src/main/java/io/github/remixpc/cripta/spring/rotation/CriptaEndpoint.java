package io.github.remixpc.cripta.spring.rotation;

import org.springframework.boot.actuate.endpoint.annotation.Endpoint;
import org.springframework.boot.actuate.endpoint.annotation.ReadOperation;
import org.springframework.boot.actuate.endpoint.annotation.Selector;
import org.springframework.boot.actuate.endpoint.annotation.WriteOperation;
import org.jspecify.annotations.Nullable;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * {@code GET /actuator/cripta}: keysets, each encrypted column (values on the primary key, on older keys, in
 * plaintext) and the re-encryption job. {@code POST /actuator/cripta} starts re-encryption, and {@code POST /actuator/cripta {"job":"reindex"}} recomputes the indexes. Never shows values or keys.
 * Expose it like any actuator endpoint ({@code management.endpoints.web.exposure.include=cripta}) and protect it.
 */
@Endpoint(id = "cripta")
@io.github.remixpc.cripta.Experimental
public class CriptaEndpoint {
    private final RotationService rotation;

    public CriptaEndpoint(RotationService rotation) {
        this.rotation = rotation;
    }

    @ReadOperation
    public Map<String, Object> status() {
        Map<String, Object> result = new LinkedHashMap<>();
        result.put("keysets", rotation.keysets());
        result.put("columns", rotation.columnStatus());
        result.put("indexes", rotation.indexStatus());
        result.put("ownerKeys", rotation.ownerKeyStatus());
        result.put("job", rotation.job());
        return result;
    }

    /**
     * Starts a background job: re-encryption of every column (default, after rotating AEAD or DAEAD), or with
     * {@code {"job": "reindex"}}, recomputing every blind and search index (after rotating MAC).
     */
    @WriteOperation
    public Map<String, Object> reencrypt(@Nullable String job) {
        boolean started = switch (job == null || job.isBlank() ? "reencrypt" : job) {
            case "reencrypt" -> rotation.startReencrypt();
            case "reindex" -> rotation.startReindex();
            default -> throw new IllegalArgumentException("job must be reencrypt or reindex");
        };
        return Map.of("started", started, "job", rotation.job());
    }

    /** {@code POST /actuator/cripta/{tenant}}: new key for the tenant, then re-encrypts its rows in the background. */
    @WriteOperation
    public Map<String, Object> rotateTenant(@Selector String tenant) {
        boolean started = rotation.startTenantRotation(tenant);
        return Map.of("started", started, "job", rotation.job());
    }
}
