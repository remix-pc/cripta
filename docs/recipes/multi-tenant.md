# Multi-tenant apps

```properties
cripta.tenants.enabled=true
cripta.tenants.strict=true        # once all data is under tenant keys
```

Every randomized `@Encrypted` value is encrypted with the current tenant's key.

- **Finding the tenant:** Hibernate's tenant (`@TenantId`) first, then a `TenantResolver` bean, then `CriptaTenant.run("acme", ...)`.
- **Which tenants get a key:** a tenant gets its key the first time something is encrypted for it. If the tenant id can come from a request (a header, a subdomain), declare a `TenantKeyPolicy` bean, for example `tenants::existsById`, so made-up tenants get `TenantNotAllowedException` instead of a new key. Spring and Quarkus pick it up; without it every tenant is allowed. Tenants that already have a key are not affected.
- **A forgotten filter is harmless:** a query that leaves out `where tenant = ?` fails to decrypt instead of returning another customer's data.
- **Isolation:** a leaked tenant key exposes only that tenant. `TenantCipher.forget("acme")` erases the whole tenant at once. Other nodes drop the key when their cache expires, or at once if they call `evict("acme")`.
- **Rotating one tenant's key:** `POST /actuator/cripta/acme` gives the tenant a new key, then re-encrypts that tenant's rows in the background. Entities need `@TenantId` or a `@TenantColumn` field.
- **Older tenant keys:** each rotation adds a key and keeps the old ones, and the default `varchar(4000)` column holds about a dozen. When it is full, rotation fails with a message that says so. After the tenant's values are re-encrypted everywhere they are stored, `TenantCipher.removeOlderKeys("acme")` keeps only the current key. It is irreversible: values still under a removed key can no longer be read.
- **Strict mode:** without it, values written before tenant keys were turned on, which use the application key, still decrypt for any tenant, so someone with write access to the database can move them between tenants. Each column where such a value is read is logged once as a warning (`cripta: Pedido.obs holds values under the application key...`). Re-encrypt those columns under tenant keys, then turn `strict` on.
- **Shared across tenants:** deterministic fields, blind indexes and search indexes still use application keys. They reveal equal values across tenants.
