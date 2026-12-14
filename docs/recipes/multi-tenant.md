# Multi-tenant apps

```properties
cripta.tenants.enabled=true
cripta.tenants.strict=true        # once all data is under tenant keys
```

Every randomized `@Encrypted` value is encrypted with the current tenant's key.

- **Finding the tenant:** Hibernate's tenant (`@TenantId`) first, then a `TenantResolver` bean, then `CriptaTenant.run("acme", ...)`.
- **A forgotten filter is harmless:** a query that leaves out `where tenant = ?` fails to decrypt instead of returning another customer's data.
- **Isolation:** a leaked tenant key exposes only that tenant. `TenantCipher.forget("acme")` erases the whole tenant at once.
- **Rotating one tenant's key:** `POST /actuator/cripta/acme` gives the tenant a new key, then re-encrypts that tenant's rows in the background. Entities need `@TenantId` or a `@TenantColumn` field.
- **Strict mode:** without it, values written before tenant keys were turned on, which use the application key, still decrypt for any tenant. Turn `strict` on when the migration is done.
- **Shared across tenants:** deterministic fields, blind indexes and search indexes still use application keys. They reveal equal values across tenants.
