# Upgrading from 1.x to 2.0.0

Align all Cripta dependencies and the CLI at 2.0.0. Inventory queues, retries, dead letters, caches and persisted JSON. Before switching writers, test with representative synthetic records and verify that old readers can be retired. Review [earlier changes](#earlier-upgrades) if coming from before 1.3.

## Breaking changes

- For Spring Boot, configure the [strict role](e2ee.md) and its matching bean. Remove field keys from relays, including inherited environment variables. Migrate outbound DTOs to sealed bytes before exposing a route. Existing applications that intentionally decrypt fields must set `cripta.security.strict-mode=false`. Quarkus and standalone persistence adapters do not implement this Spring switch.
- Direct users of `cripta-core` must add `cripta-passwords` for PasswordHasher and `cripta-migration` for ColumnMigrator and JdbcSubjectKeyStore. Java package names are unchanged. The Spring starter and Quarkus extension include both dependencies.
- Register the matching Jackson module on each mapper that handles `@JsonEncrypted`. Standard annotation processing now rejects a missing module. Remove any old plaintext messages from retry queues using a trusted endpoint before deploying. Existing encrypted field formats still work.

- The core Keygen command now requires an existing master key or a KMS. Use HTTPS for remote Vault and Cripta AWS endpoint overrides. Local HTTP is for isolated development only.
- Secret values in CriptaProperties are write-only JavaBean properties. Use the existing property names for configuration. Do not export configuration beans. TokenService.ApiKey and CriptaAudit.AccessEvent retain their explicit accessors but are no longer records. Code relying on generated equality, destructuring or automatic JSON output needs review.
- Error messages no longer include raw driver/provider exceptions, row IDs or user-supplied encryption contexts. The default audit log omits identifiers. Configure a trusted custom audit sink only if necessary.
- The sample now encrypts the id as well as the name. Migrate legacy sample payloads at a trusted endpoint.

- Tenant rotation now uses `POST /actuator/cripta` with a JSON body such as `{"job":"rotate-tenant","tenant":"acme"}`. The tenant path selector has been removed to keep identifiers out of access logs. Do not pass a tenant in query parameters. Protect this endpoint and disable request-body capture.

## Earlier upgrades

Check stored data, code and configuration against each applicable row.

| From | Change |
|---|---|
| ≤ 0.5 | `@JsonEncrypted` moved to `io.github.remixpc.cripta.JsonEncrypted`. |
| ≤ 0.6 | The groupId is now `io.github.remix-pc` (Java packages are unchanged). |
| ≤ 0.8 | Second-level cache entries now use their own context. **Clear the second-level cache when upgrading**: entries written by older versions will fail to decrypt. |
| ≤ 0.8 | `SubjectForgottenException` no longer puts the subject id in its message; use `subjectId()`. |
| ≤ 0.8 | `PasswordHasher.verify` returns `false` for stored hashes costing more than 4× the current parameters. |
| 0.9 | Nothing breaking. |
| ≤ 1.2 | `@JsonEncrypted` values are bound to `json:` + the context, so a DTO no longer accepts values of a database column with the same name. JSON written by ≤ 1.2 and still stored (caches, queues, outbox tables) fails to decrypt: **clear it**, or set `cripta.json.accept-legacy-context=true` (or `new CriptaJacksonModule(cipher, true)`) until it has been rewritten, then turn it off. Database columns are not affected. |
| ≤ 1.2 | `vault-transit://` refuses a plain `http://` `VAULT_ADDR` unless it is a loopback address. Use `https://`. The legacy HTTP override is disabled in 2.0.0. |
| ≤ 1.2 | Keysets with other parameters than cripta's (e.g. AES-128, HMAC with 16-byte tags) stop the app at start-up. Set `cripta.allow-nonstandard-keysets=true` (`CRIPTA_ALLOW_NONSTANDARD_KEYSETS=true`), run `cripta rotate`, re-encrypt (or re-index), remove the old key, then turn the setting off. |
| ≤ 1.2 | `FieldCipher` refuses contexts of the form `<name>\|<number>:...`. Rename such a context, and re-encrypt its column with the new name. |
| ≤ 1.2 | Row tags written by 1.3 bind the id's type: 1.2 nodes cannot verify them. Upgrade every node before writing, as for any rolling upgrade. 1.3 still verifies tags written before. |
| any | Turn on `cripta.tenants.strict` once all tenant data is under tenant keys. |
