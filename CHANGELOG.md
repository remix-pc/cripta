# Changelog

From 1.0.0, cripta follows [semantic versioning](https://semver.org). See [API stability](docs/stability.md) and [upgrading to 2.0.0](docs/migration.md).

## 2.0.0

### Breaking changes

- Spring Boot now requires a role and a matching bean by default. Trusted field applications must explicitly set `cripta.security.strict-mode=false`.
- Direct core consumers must add `cripta-passwords` and `cripta-migration` where needed. Tenant rotation takes a JSON request body. Review [configuration and API changes](docs/migration.md) before upgrading.

### Security and integrations

- [Privacy audit](docs/auditoria-de-privacidade.md) covers annotation-blind serialization, key generation, configuration secrets, diagnostics, JDBC retention and transport checks. See [migration notes](docs/migration.md) for API and error-reporting changes.

- Added experimental single-recipient [E2EE](docs/e2ee.md), binary envelopes, public-key relays, authenticated delivery, JDBC replay claims and device revocation. The Spring starter now requires a strict role by default. See [breaking changes](docs/migration.md).
- Added cripta-testing for synthetic plaintext checks. Jackson 2 and 3 now discard conversion exceptions that could contain decrypted input. Both @JsonEncrypted and @ProtectedJson now reject missing modules under default Jackson annotation processing.
- Extracted cripta-passwords and cripta-migration. Added Docker-backed Kafka and RabbitMQ tests.
- The sample now protects both id and nome in messages. Migrate existing plaintext identifiers and names before reading older records. The sample also redacts object summaries.
- CLI keygen no longer prints a new master key by default. Supply a KMS or an existing master key. New POSIX files require --master-key-file. Explicit console display requires --show-master-key outside CI.

## 1.3.0 — 2026-12-15

**Upgrading:** read [migration](docs/migration.md) first. Three changes can need action:
- stored `@JsonEncrypted` JSON (caches, queues) needs `cripta.json.accept-legacy-context=true` until it is rewritten (A12);
- keysets with other parameters than cripta's stop start-up (A5);
- 1.2 nodes cannot verify row tags written by 1.3, so upgrade every node before writing (A9).

- **Security audit fixes** (see [the audit](docs/security-audit-2026-12.md)):
  - A1: `usesPrimaryKey` returns false for a corrupted value instead of throwing, so one bad row no longer hides a column's rotation status. Re-encryption stops on it with a message naming the row.
  - A2: one unreadable tenant or subject key no longer stops the others from being re-wrapped or counted. The re-wrap reports how many failed. The rotation job re-wraps tenant and subject keys independently.
  - A3: a `TenantKeyPolicy` bean decides which tenants may get a new key; refused ones get `TenantNotAllowedException`. Without the bean every tenant is allowed, as before. Two `TenantKeyPolicy` beans are a configuration error, in Spring and in Quarkus.
  - A4: `FieldCipher` refuses contexts of the form `<name>|<number>:...`, which cripta reserves for its own associated data (e.g. the wrapping of tenant and subject keys).
  - A5, **may need action:** keysets must hold the parameters cripta generates (AES-256-GCM, AES-256-SIV, HMAC-SHA256 with 32-byte tags, AES-256-GCM-HKDF 4 KB). Others, such as AES-128, stop the app at start-up unless `cripta.allow-nonstandard-keysets=true` (`CRIPTA_ALLOW_NONSTANDARD_KEYSETS`). `cripta rotate` accepts them, so you can rotate away.
  - A6: `TenantCipher.evict(tenant)` and `SubjectCipher.evict(id)` drop a node's cached key at once, so a `forget` on another node takes effect without waiting for the cache TTL.
  - A7: `TenantCipher.removeOlderKeys(tenant)` removes the keys left by earlier rotations. A keyset too large for its column now fails with a message that says what to do. If the tenant is rotated while it runs, it removes nothing and fails. In a cluster, see the steps in [multi-tenant](docs/recipes/multi-tenant.md) first.
  - A8: `TokenService` throws `CriptaException` instead of `NullPointerException` for null arguments.
  - A9: new row tags bind the kind of id (integer, UUID, string, other), so `1L` and `"1"` no longer share a tag. Tags written before still verify, and are replaced when the row is next updated. A 1.2 node cannot verify tags written by 1.3.
  - A10: with tenant keys on and strict mode off, reading an application-key value logs a warning, once per column.
  - A11: `vault-transit://` refuses plain `http://` to a non-loopback `VAULT_ADDR` (`CRIPTA_VAULT_ALLOW_HTTP=true` overrides), rejects `.` and `..` in the URI, and sends only well-formed Transit ciphertexts.
  - A12, **needs action:** `@JsonEncrypted` values are bound to `json:` + the context, so a DTO no longer accepts values of a database column with the same name. Stored JSON written before is read only with `cripta.json.accept-legacy-context=true`. See [migration](docs/migration.md).
- **CLI:** `cripta --version` reports the version of the build it came from.

## 1.2.0 — 2026-12-14

- **Reindex job:** after rotating the MAC keyset, `POST /actuator/cripta` with `{"job":"reindex"}` recomputes every `@BlindIndex` and `@SearchIndex` column in the background, tenant keys included. `GET /actuator/cripta` lists them under `indexes`. `ColumnMigrator.reindex` and `reindexSearch` take a progress listener.
- **Quarkus:** tenant keys (`cripta.tenants.*`), per-person keys (`cripta.subjects.*`) and the rotation jobs (`CriptaRotation`, `cripta.rotation.*`), as in Spring Boot. Native images are built and tested in CI. Tested on Quarkus 3.40 and 4.0.
- **Hibernate ORM 8 preview:** the `cripta-hibernate` jar built against 7.4 runs on 8.0.0.CR3: its tests pass with the 8 runtime (`-P hibernate8`). CI runs it, and the Quarkus 4 build, without blocking.
- **Rotation engine:** the background jobs moved from the Spring starter to `cripta-hibernate` (`CriptaRotation`), shared by Spring and Quarkus. `RotationService` keeps its API.

## 1.1.0 — 2026-12-14

- **Maven Central:** the first version published there, as `io.github.remix-pc:*:1.1.0`.
- **Spring Data R2DBC:** new `cripta-spring-data-r2dbc`, for reactive apps. Same annotation and column format as JDBC; tenants come from the Reactor context.
- **Quarkus:** new `cripta-quarkus` extension for Quarkus 3.40, JVM mode. Keys come from config, `@Encrypted` works on Hibernate ORM, and ciphers are injectable.
- **Spring Data JDBC:** the encryption engine is shared with R2DBC (`RelationalEncryption`, internal). Saves are matched to their objects across threads.

## 1.0.0 — 2026-12-13

- **Search reindex:** `ColumnMigrator.reindexSearch` and `cripta reindex-search` recompute `@SearchIndex` columns after rotating the MAC keyset. `reindex` and `reindex-search` take `--tenant-column` for values under tenant keys.
- **Spring Data JDBC:** `@Encrypted` also works in embedded objects, child entities, and lists, sets and maps of them.
- **API:** `CriptaObservers` and `KeyWrapStatus` are now stable. Javadoc is checked on every release build.
- **Builds:** GitHub Actions CI runs the full build, Docker tests included.

## 0.9.0

- **Security review:**
  - Argon2 hashes with huge costs are rejected before they are parsed.
  - Subject ids are left out of exception messages.
  - Owner ids reject control characters.
  - Second-level cache entries use their own context.
  - New `cripta.tenants.strict`.
- **Tests:** jqwik property tests and fuzzing of every format; compatibility vectors that freeze stored formats.
- **API markers:** `@Experimental` and `@Internal`.
- **New module:** `cripta-spring-data-jdbc`.
- **Docs:** the `docs/` site.

## 0.8.0

- **Search:** `@SearchIndex`, prefix and word search on encrypted fields.
- **Tenant keys:** rotate one tenant's key; re-wrap tenant and subject keys after an AEAD rotation.
- **Audit:** `CriptaAudit`.
- **New module:** `cripta-benchmarks` (JMH).

## 0.7.0

- **Tenants:** one key per tenant.
- **Complex types:** `@Encrypted` records, lists and maps, stored as encrypted JSON.
- **Maven Central prep:** groupId `io.github.remix-pc`.

## 0.6.0

- **Operations:** `/actuator/cripta` shows rotation status and runs background re-encryption; Micrometer metrics.
- **New module:** `cripta-jackson2`.
- **Breaking:** `@JsonEncrypted` moved to `io.github.remixpc.cripta`.

## 0.5.0

- **New module:** `cripta-jackson` (`@JsonEncrypted`).
- **Spring Data:** derived queries such as `findByEmail` run on blind indexes.

## 0.4.0

- **Row binding:** `@RowTag` binds values to their row.
- **KMS:** Azure Key Vault.

## 0.1.0 to 0.3.0

- **Core:** `FieldCipher`, `@Encrypted`, `@BlindIndex`, deterministic mode, `PasswordHasher` (Argon2id), `StreamCipher`, `TokenService` and `Masker`.
- **Spring Boot starter.**
- **CLI:** `keygen`, `rotate`, `reencrypt`, `reindex`.
- **KMS modules:** AWS, GCP, Vault.
- **LGPD:** `SubjectCipher`, crypto-shredding.
