# Quarkus

Use this field encryption extension in trusted applications. The Spring strict-mode switch does not apply. For [end-to-end messaging](../e2ee.md) use the standalone API. The default build uses Quarkus 3.40.2.

```xml
<dependency>
  <groupId>io.github.remix-pc</groupId>
  <artifactId>cripta-quarkus</artifactId>
  <version>2.0.0</version>
</dependency>
```

```properties
cripta.master-key=${CRIPTA_MASTER_KEY}
cripta.keysets.aead=${CRIPTA_AEAD_KEYSET}
cripta.keysets.mac=${CRIPTA_MAC_KEYSET}
cripta.keysets.daead=${CRIPTA_DAEAD_KEYSET}
```

The property names are the same as in Spring Boot, and keysets also come from the `CRIPTA_<PURPOSE>_KEYSET` variables. Entities use the JPA annotations (`@Encrypted`, `@BlindIndex`, `@RowTag`, `@EntityListeners(CriptaListener.class)`), and the same columns can be read by a Spring app.

```java
@Inject FieldCipher cipher;          // also DeterministicCipher, BlindIndexer, PasswordHasher, TokenService, StreamCipher
```

## Tenant and per-person keys

```properties
cripta.tenants.enabled=true
cripta.subjects.enabled=true
```

The tenant comes from Hibernate multi-tenancy (`@TenantId`) or from `CriptaTenant.run(tenant, ...)`. Mark the tenant field with `@TenantId` or `@TenantColumn` so that one tenant's rows can be re-encrypted after rotating its key.

## Rotation

`CriptaRotation` runs the same background jobs as the Spring actuator endpoint. The extension adds no HTTP endpoint: expose the jobs in your own resource, behind your own security. Disable request-body logging and authorize each tenant operation.

```java
@Path("/admin/cripta")
@RolesAllowed("admin")
public class CriptaAdmin {
    @Inject CriptaRotation rotation;

    @GET public Map<String, Object> status() {
        return Map.of("columns", rotation.columnStatus(), "indexes", rotation.indexStatus(), "job", rotation.job());
    }
    @POST @Path("/reencrypt") public boolean reencrypt() { return rotation.startReencrypt(); }       // after AEAD/DAEAD
    @POST @Path("/reindex") public boolean reindex() { return rotation.startReindex(); }             // after MAC
    @POST @Path("/tenant") @Consumes("text/plain") public boolean tenant(String id) { return rotation.startTenantRotation(id); }
}
```

`cripta.rotation.reencrypt-on-startup=true` starts re-encryption when the app starts. `cripta.rotation.batch-size`, `pause` and `from-plaintext` work as in Spring Boot.

## Notes

- **Fails fast:** without an AEAD keyset, the app does not start.
- **Native images:** the native profile is separate from the default JVM verification. `@Encrypted` records and objects are stored as JSON: annotate those types with `@RegisterForReflection`, as for any Jackson type in a native image.
- **Quarkus 4.0:** preview only. Validate separately before changing the platform version.
