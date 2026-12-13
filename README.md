# cripta

Encryption for Java and JPA that's hard to get wrong: encrypted fields, search on encrypted data, passwords, files and tokens. It's built on [Google Tink](https://developers.google.com/tink) and [Password4j](https://github.com/Password4j/password4j), so it has no homemade crypto.

```java
@Entity @DynamicUpdate @EntityListeners(BlindIndexListener.class)
class Cliente {
  @Encrypted private String cpf;                        // "cripta1:ARNW..." in the database
  @Encrypted private LocalDate nascimento;              // also Integer, Long, BigDecimal, Instant, byte[]...

  @Encrypted private String email;                      // randomized...
  @BlindIndex(of = "email", normalize = LOWER_TRIM)     // ...but searchable, case-insensitive
  private String emailBidx;

  @Encrypted(mode = DETERMINISTIC) @Column(unique = true)
  private String cartaoSus;                             // where cartaoSus = :x and unique constraints work
}

repo.findByEmailBidx(BlindIndexes.of(Cliente.class, "emailBidx", "Maria@X.com"));
```

| What | API | Under the hood |
|---|---|---|
| Field encryption | `@Encrypted`, `FieldCipher` | AES-256-GCM, value bound to `Entity.field` |
| Exact-match search | `@Encrypted(mode = DETERMINISTIC)`, `DeterministicCipher` | AES-256-SIV |
| Normalized search | `@BlindIndex`, `BlindIndexer` | HMAC-SHA256, one domain per index |
| Passwords | `PasswordHasher` | Argon2id (OWASP params), optional pepper, `needsRehash` |
| Files and streams | `StreamCipher` | AES-256-GCM-HKDF, 4 KB segments, flat memory |
| API keys, signed links | `TokenService` | 256-bit random tokens stored as SHA-256; HMAC with expiry |
| Logs | `Masker` | `***.***.***-09`, `m***@gmail.com` |

## Use (Spring Boot 4, Hibernate 7.4, Java 21)

```xml
<dependency>
  <groupId>io.github.remixpc.cripta</groupId>
  <artifactId>cripta-spring-boot-starter</artifactId>
  <version>0.2.0-SNAPSHOT</version>
</dependency>
```

Generate the keys once and keep them in your secret manager:

```sh
java -cp "<cripta-core and deps>" io.github.remixpc.cripta.Keygen
# CRIPTA_MASTER_KEY=...        32 random bytes, Base64; encrypts the keysets below
# CRIPTA_AEAD_KEYSET=...       required: @Encrypted
# CRIPTA_DAEAD_KEYSET=...      optional: deterministic mode
# CRIPTA_MAC_KEYSET=...        optional: @BlindIndex, TokenService.sign
# CRIPTA_STREAMING_KEYSET=...  optional: StreamCipher
```

Set them as environment variables or as `cripta.master-key` and `cripta.keysets.<purpose>` (or `cripta.keysets.<purpose>-file`). Each keyset only turns on its own features.

The app refuses to start in these cases:
- a required keyset is missing;
- a keyset is in cleartext and `cripta.allow-cleartext-keyset=true` isn't set (that setting is for local development only);
- an entity uses `@BlindIndex` but doesn't declare `BlindIndexListener`.

The `PasswordHasher` settings are `cripta.password.memory-kib`, `cripta.password.iterations`, `cripta.password.parallelism` and `cripta.password.pepper`.

`/actuator/health/cripta` shows how many keys each keyset has and the id of its primary key. It never shows key material.

## Limits

- **Randomized fields can't be searched with `where`.** Use a blind index or deterministic mode for that. Both reveal which rows hold equal values, so don't use them on low-cardinality fields like sex, state or yes/no.
- **Rotating the DAEAD or MAC keyset needs a reindex.** Old data keeps decrypting, but deterministic values and blind indexes must be recomputed, or equality lookups stop finding old rows. Rotating AEAD and STREAMING needs no reindex.
- **Use `@DynamicUpdate` on entities with encrypted fields.** Without it, every update rewrites unchanged encrypted columns with fresh ciphertext.
- **Text columns grow.** Plan for about `4/3 × (bytes + 33) + 9` characters; the default column length is 1024.
- **Protects against** leaked dumps and backups, SQL injection reads and curious DBAs.
- **Doesn't protect against** a compromised application server, because the keys live in its memory. It also doesn't stop values being swapped between rows of the same column.

## Build

```sh
./mvnw verify   # needs Docker for the Postgres end-to-end tests
```

## Roadmap

- v0.3: CLI (keygen, rotate, reencrypt/reindex), AWS, GCP and Vault KMS, per-person keys for crypto-shredding (LGPD).
