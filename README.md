# cripta

[![Maven Central](https://img.shields.io/maven-central/v/io.github.remix-pc/cripta-core)](https://central.sonatype.com/namespace/io.github.remix-pc) [![CI](https://github.com/remix-pc/cripta/actions/workflows/ci.yml/badge.svg)](https://github.com/remix-pc/cripta/actions/workflows/ci.yml) [![Docs](https://img.shields.io/badge/docs-remix--pc.github.io%2Fcripta-blue)](https://remix-pc.github.io/cripta/)

Encryption for Java and JPA that's hard to get wrong: encrypted fields, search on encrypted data, passwords, files and tokens. It's built on [Google Tink](https://developers.google.com/tink) and [Password4j](https://github.com/Password4j/password4j), so it has no homemade crypto.

```java
@Entity @DynamicUpdate @EntityListeners(CriptaListener.class)
class Cliente {
  @Encrypted private String cpf;                        // "cripta1:ARNW..." in the database
  @Encrypted private LocalDate nascimento;              // also Integer, Long, BigDecimal, Instant, byte[]...
  @Encrypted private Endereco endereco;                 // records, objects, List, Map: stored as encrypted JSON

  @Encrypted private String email;                      // randomized...
  @BlindIndex(of = "email", normalize = LOWER_TRIM)     // ...but searchable, case-insensitive
  private String emailBidx;

  @Encrypted(mode = DETERMINISTIC) @Column(unique = true)
  private String cartaoSus;                             // where cartaoSus = :x and unique constraints work

  @RowTag @Column(length = 43)
  private String rowTag;                                // values copied from another row fail on load
}

interface ClienteRepository extends JpaRepository<Cliente, Long> {
  Optional<Cliente> findByEmail(String email);          // runs on emailBidx: finds " MARIA@x.com"
}
```

| What | API | Under the hood |
|---|---|---|
| Field encryption | `@Encrypted`, `FieldCipher` | AES-256-GCM, value bound to `Entity.field` |
| Exact-match search | `@Encrypted(mode = DETERMINISTIC)`, `DeterministicCipher` | AES-256-SIV |
| Normalized search | `@BlindIndex`, `BlindIndexer` | HMAC-SHA256, one domain per index |
| Prefix and word search | `@SearchIndex` | HMAC tokens per prefix or word; `findByNomeContaining`, `StartingWith` |
| Access audit | `cripta.audit.enabled`, `CriptaAudit` | who read or wrote which encrypted fields of which row; never values |
| Passwords | `PasswordHasher` | Argon2id (OWASP params), optional pepper, `needsRehash` |
| Files and streams | `StreamCipher` | AES-256-GCM-HKDF, 4 KB segments, flat memory |
| API keys, signed links | `TokenService` | 256-bit random tokens stored as SHA-256; HMAC with expiry |
| Encrypted JSON | `@JsonEncrypted` (`cripta-jackson`, `cripta-jackson2`) | DTOs, messages, cache: any type, same format as the database |
| Row integrity | `@RowTag`, `RowTagger` | HMAC over id + plaintext; detects values swapped between rows |
| Multi-tenant apps | `cripta.tenants.enabled`, `TenantCipher` | one key per tenant; another tenant's row fails to decrypt; `forget(tenant)` |
| Right to erasure (LGPD) | `SubjectCipher` | one key per person; `forget(id)` makes their data unreadable |
| Rotation and adoption | `ColumnMigrator`, `cripta` CLI | batch re-encrypt, reindex, encrypt existing plaintext |
| Master key in a KMS | `cripta-kms-aws`, `-gcp`, `-azure`, `-vault` | the KMS key never leaves the KMS |
| Operations | `/actuator/cripta`, Micrometer | rotation status per column, background re-encryption, `cripta.operations` metrics |
| Logs | `Masker` | `***.***.***-09`, `m***@gmail.com` |
| Without JPA | `cripta-spring-data-jdbc` | `@Encrypted` on Spring Data JDBC aggregates, nested objects included; same column format |
| Reactive | `cripta-spring-data-r2dbc` | `@Encrypted` on Spring Data R2DBC entities and records; tenant from the Reactor context |
| Quarkus | `cripta-quarkus` | keys from config, `@Encrypted` on Hibernate ORM, tenant and per-person keys, rotation jobs, native images |

## Use (Spring Boot 4, Hibernate 7.4, Java 21)

```xml
<dependency>
  <groupId>io.github.remix-pc</groupId>
  <artifactId>cripta-spring-boot-starter</artifactId>
  <version>1.2.0</version>
</dependency>
```

Generate the keys once and keep them in your secret manager:

```sh
java -jar cripta-cli-all.jar keygen
# CRIPTA_MASTER_KEY=...        32 random bytes, Base64; encrypts the keysets below
# CRIPTA_AEAD_KEYSET=...       required: @Encrypted
# CRIPTA_DAEAD_KEYSET=...      optional: deterministic mode
# CRIPTA_MAC_KEYSET=...        optional: @BlindIndex, TokenService.sign
# CRIPTA_STREAMING_KEYSET=...  optional: StreamCipher
```

To keep the master key in a KMS instead, add `cripta-kms-aws`, `cripta-kms-gcp`, `cripta-kms-azure` or `cripta-kms-vault` and set `cripta.kms-uri` (or `CRIPTA_KMS_URI`) before running keygen. The URI looks like `aws-kms://arn:...`, `gcp-kms://projects/...`, `azure-kv://<vault>.vault.azure.net/keys/<name>` (RSA key with wrapKey/unwrapKey) or `vault-transit://key` (`VAULT_ADDR` must be `https://`, except on loopback or with `CRIPTA_VAULT_ALLOW_HTTP=true`).

Set them as environment variables or as `cripta.master-key` and `cripta.keysets.<purpose>` (or `cripta.keysets.<purpose>-file`). Each keyset only turns on its own features.

The app refuses to start in these cases:
- a required keyset is missing;
- a keyset is in cleartext and `cripta.allow-cleartext-keyset=true` isn't set (that setting is for local development only);
- a keyset has a key with other parameters than the ones cripta generates, such as AES-128 imported from elsewhere, and `cripta.allow-nonstandard-keysets=true` (`CRIPTA_ALLOW_NONSTANDARD_KEYSETS`) isn't set. Turn it on only while you rotate to a standard key: `cripta rotate` accepts such keysets;
- an entity uses `@BlindIndex` or `@RowTag` but doesn't declare `CriptaListener`.

The `PasswordHasher` settings are `cripta.password.memory-kib`, `cripta.password.iterations`, `cripta.password.parallelism` and `cripta.password.pepper`.

`/actuator/health/cripta` shows how many keys each keyset has and the id of its primary key. It never shows key material.

## Searching encrypted fields with Spring Data

A derived query on a property with a `@BlindIndex`, like `findByEmail`, `existsByEmail`, `countByEmailAndNome` or `findByEmailIn(list, sort)`, runs on the index column. The argument is normalized the same way. Only equality, `In`, `IsNull` and their negations work on these properties, because the index can't answer `Containing`, `StartingWith` or ranges. Any other shape stops the app at startup with a hint to use `@Query` with `BlindIndexes.of(...)`. Deterministic `@Encrypted` fields need nothing: `findByCartaoSus(x)` already works.

`Containing` and `StartingWith` work on properties with a `@SearchIndex`:

```java
@Encrypted private String endereco;
@SearchIndex(of = "endereco") @Column(length = 2048) private String enderecoSearch;   // WORD_PREFIXES

List<Cliente> findByEnderecoContaining(String words);   // "gard olin" finds "Rua das Gardênias, Olinda"
```

- **How it works:** the index stores keyed hashes (HMAC) of the prefixes, 3 to 8 characters, of each word (`WORD_PREFIXES`), of whole words (`WORDS`) or of the whole value (`PREFIX`, for `StartingWith`). Case, accents and extra spaces are ignored.
- **False positives:** queries longer than 8 characters are cut, so rows that merely share those 8 characters also come back from the database. cripta decrypts the rows and drops them before returning, which is also why counts, `exists` and `Top` are computed after loading. Searches can't be combined with `Or`.
- **What it reveals:** more than a blind index. Rows that share a word or a prefix share a token, and the number of tokens hints at the length of the value. Use it on names and addresses, not on secrets, and never on fields with few distinct values.
- **Writing queries by hand:** use `SearchIndexes.likePatterns(...)` to build the `like` conditions and `SearchIndexes.matches(...)` to filter the results. To turn this off, set `cripta.repositories.blind-index-queries=false`.

## Encrypted JSON

Add `cripta-jackson` (Jackson 3, Spring Boot 4's default) or `cripta-jackson2` (Jackson 2, `com.fasterxml`) and annotate DTO fields with `@JsonEncrypted`. Both use the same format, so a message written with one can be read with the other. The starter registers whichever module is present.

```java
record ClienteMessage(Long id, String nome, @JsonEncrypted String cpf, @JsonEncrypted Endereco endereco) {}
// {"id":1,"nome":"Maria","cpf":"cripta1:AQ...","endereco":"cripta1:AU..."}
```

Strings are encrypted as they are. Other types (numbers, dates, objects, lists) are written as JSON first. The context is `json:` + `SimpleClassName.property` (or the annotation's `context`), so a value copied from a database column is rejected too. Reading rejects plaintext and values moved from another field. To read JSON written by 1.2 or earlier while you migrate, set `cripta.json.accept-legacy-context=true`. Use it on DTOs, not on entities: an entity's `@Encrypted` protects the database, and its API output stays plaintext.

## Rotating keys

```sh
java -jar cripta-cli-all.jar rotate AEAD   # prints the new CRIPTA_AEAD_KEYSET; deploy it first
java -jar cripta-cli-all.jar reencrypt --jdbc-url jdbc:postgresql://db/app --user app \
     --table cliente --column cpf --context Cliente.cpf      # password from CRIPTA_DB_PASSWORD
java -jar cripta-cli-all.jar reindex --jdbc-url ... --table cliente --source email \
     --source-context Cliente.email --index email_bidx --index-name Cliente.email --normalize LOWER_TRIM
```

Jobs commit each batch and skip rows already on the new key, so they can be stopped and run again. `--from-plaintext` encrypts a column that had data before cripta. Inside the app, the same jobs are on the `ColumnMigrator` bean.

## Row integrity

Column encryption binds a value to its column, not to its row. Someone with write access to the database could copy patient B's diagnosis into patient A's row and it would still decrypt. `@RowTag` stores an HMAC over the entity's id and the plaintext of its `@Encrypted` fields (or `covers = {...}`). Loading a row that fails the check throws `RowTamperedException`.

- The id must exist before the insert: use `SEQUENCE`, UUID or an assigned id, not `IDENTITY`.
- Rotating the MAC keyset needs no re-tagging, because old tags still verify.
- To adopt it on a table with data, use `@RowTag(allowMissing = true)` and call `RowTags.refresh(entity)` and save each row. Then turn `allowMissing` off.
- The tag doesn't detect a whole row being replaced by an older version of itself, for example a restore.

## Rotation without downtime

`/actuator/cripta` lists the keysets and, for each `@Encrypted` column, how many values use the primary key, older keys or plaintext. Column scans are cached for 5 minutes. A `POST` request starts a background job that re-encrypts every column batch by batch while the app keeps running. To run the job at startup instead, set `cripta.rotation.reencrypt-on-startup=true` on one instance.

- Each update is a compare-and-set, so a row the app changes during the job is skipped, never overwritten.
- You can tune the job with `cripta.rotation.batch-size`, `cripta.rotation.pause` and `cripta.rotation.from-plaintext`.
- Expose the endpoint like any actuator endpoint (`management.endpoints.web.exposure.include=cripta`) and keep it behind authentication.
- Blind indexes are not part of the job: after rotating the MAC keyset, run `reindex`.

With Micrometer present, every operation is counted as `cripta.operations{primitive, operation, outcome}`. A rise in `outcome=failure` for `field.decrypt` or `row_tag.verify` points to tampering or a wrong keyset. Metrics carry no values, contexts or keys.

## One key per tenant

With `cripta.tenants.enabled=true`, every randomized `@Encrypted` value is encrypted with the current tenant's key, which is kept in `cripta_tenant_key`, encrypted by the AEAD keyset.

- **Finding the tenant:** cripta uses Hibernate's tenant (`@TenantId`, `tenantIdentifier`) when there is one. Otherwise it asks a `TenantResolver` bean, then `CriptaTenant.run("acme", ...)`. With no tenant, writes fail.
- **What it stops:** a query that forgets `where tenant = ?` gets decryption errors instead of another customer's data, and one leaked tenant key exposes only that tenant.
- **Erasing a tenant:** `TenantCipher.forget("acme")` makes all of that tenant's data unreadable at once.
- **Shared across tenants:** deterministic fields and blind indexes still use the application keys, so they can be searched. The second-level cache also uses the application key, because it has no tenant.
- **Strict mode:** values written before tenant keys were turned on use the application key and still decrypt for any tenant. Once they are migrated, set `cripta.tenants.strict=true` and such values are refused.
- **Rotating one tenant's key:** `POST /actuator/cripta/{tenant}` gives the tenant a new key, then re-encrypts that tenant's rows in the background. It covers every entity with `@TenantId` or a `@TenantColumn` field. Old values keep decrypting meanwhile.
- **Rotating the application AEAD key:** the background job (`POST /actuator/cripta`) also re-wraps tenant and subject keys with the new AEAD key. Once `ownerKeys` shows `onOlderKeys=0`, the old AEAD key can be removed. The job leaves tenant values in columns alone; the endpoint counts them as `ownKeys`.

Complex types (records, objects, `List`, `Map`) work with or without tenant keys. They are written as JSON with Spring Boot's `JsonMapper` (or Jackson 2) and then encrypted. Dirty checking compares the JSON, so changing a list in place is saved. Deterministic mode supports simple types only.

## Access audit

With `cripta.audit.enabled=true`, cripta sends an event whenever an entity with `@Encrypted` fields is loaded, inserted, deleted, or updated in an encrypted field. Each event holds the action, entity, id, encrypted fields, tenant and principal, never values. The principal comes from Spring Security when it is present, or from `CriptaAudit.setPrincipal(...)`. Events go to a `CriptaAudit.Sink` bean, or else to the `cripta.audit` logger at INFO, so they can be routed to their own appender. A list of 10,000 rows produces 10,000 events, so aggregate in the sink if that is too much. Calls to `FieldCipher` outside Hibernate are not audited.

## Forgetting a person

With `cripta.subjects.enabled=true`, `SubjectCipher` keeps one key per person in `cripta_subject_key`, encrypted by the AEAD keyset. `forget(id)` deletes that key, and the person's values become noise everywhere, old backups included. This holds as long as nobody restores the deleted key from a backup. Other nodes can still read the data until their key cache expires (`cripta.subjects.cache-ttl`, 60 s by default), or until they call `evict(id)`.

## Limits

- **Randomized fields can't be searched with `where`.** Use a blind index or deterministic mode for that. Both reveal which rows hold equal values, so don't use them on low-cardinality fields like sex, state or yes/no.
- **Rotating the DAEAD or MAC keyset needs a reindex.** Old data keeps decrypting, but deterministic values and blind indexes must be recomputed (`cripta reindex`, `cripta reindex-search`), or equality lookups stop finding old rows. Rotating AEAD and STREAMING needs no reindex.
- **Use `@DynamicUpdate` on entities with encrypted fields.** Without it, every update rewrites unchanged encrypted columns with fresh ciphertext.
- **Text columns grow.** Plan for about `4/3 × (bytes + 33) + 9` characters; the default column length is 1024.
- **Protects against** leaked dumps and backups, SQL injection reads and curious DBAs.
- **Doesn't protect against** a compromised application server, because the keys live in its memory. Without `@RowTag`, it also doesn't stop values being swapped between rows of the same column.

## Security and stability

From 1.0, cripta follows semantic versioning, and stored formats are frozen by compatibility tests that read values written with fixed keys. Every parser is fuzzed with jqwik. Features marked `@Experimental` (search indexes, audit, the actuator response) may still change in minor releases. See the [docs](https://remix-pc.github.io/cripta/): threat model, recipes, [API stability](docs/stability.md) and [migrating to 1.0](docs/migration.md). **Upgrading from 0.8 or older: clear the second-level cache**, because cache entries now use their own context. Changes per version are in the [changelog](CHANGELOG.md).


## Performance

Measured with JMH (`cripta-benchmarks`) on one thread, Java 21, a desktop CPU, for a 24-character value:

| Operation | Time |
|---|---|
| `FieldCipher` encrypt / decrypt | 0.79 µs / 0.47 µs |
| `DeterministicCipher` encrypt | 0.64 µs |
| Blind index | 0.37 µs |
| Search tokens, 4 words (`WORD_PREFIXES`) | 6.1 µs |
| Tenant decrypt, key cached | 0.49 µs |
| Load 1,000 rows with 3 text columns: plain / `@Encrypted` (H2 in memory) | 0.34 ms / 2.6 ms |

cripta adds about 0.7 µs per encrypted value read, most of it AES-GCM itself. Against a real database the network usually costs more than that. Search tokens are paid only on writes. To run them:

```sh
./mvnw -pl cripta-benchmarks -am package -DskipTests
java -cp "cripta-benchmarks/target/classes;<dependency classpath>" io.github.remixpc.cripta.bench.RunBenchmarks
```

## License

Apache-2.0

## Build

```sh
./mvnw verify   # needs Docker for the Postgres end-to-end tests
```

CI runs the same build on every push (`.github/workflows/ci.yml`).

## Status

- **Maven Central:** published from 1.1.0 under `io.github.remix-pc`. Artifacts are signed with key `E41E16065E7EC0A77713CBDA81F68A77C6CFB9AB` (on keyserver.ubuntu.com).
- Not tested against the real cloud: the GCP module is checked only for discovery and URI validation, because there is no Cloud KMS emulator. The Azure module runs against the Lowkey Vault emulator; `DefaultAzureCredential` itself is not exercised.
