# cofre

Field-level encryption for Java and JPA that is hard to get wrong. It's built on [Google Tink](https://developers.google.com/tink), so it implements no cryptography of its own.

```java
@Entity @DynamicUpdate
class Cliente {
  @Encrypted @Column(length = 512)
  private String cpf;          // stored as "cofre1:ARNW...", read back as "123.456.789-09"
}
```

- AES-256-GCM, with a random IV per value and authentication.
- Each value is bound to its column (`Entity.field`), so a value copied into another column fails to decrypt.
- Key rotation: old values keep decrypting and new values use the new key.
- The second-level cache stores ciphertext, never plaintext.
- `Masker` hides CPF, e-mail, card and phone numbers in logs.

## Use (Spring Boot 4, Hibernate 7.4, Java 21)

```xml
<dependency>
  <groupId>io.github.remixpc.cofre</groupId>
  <artifactId>cofre-spring-boot-starter</artifactId>
  <version>0.1.0-SNAPSHOT</version>
</dependency>
```

Generate keys once and keep them in your secret manager:

```sh
java -cp "cofre-core.jar:tink.jar:protobuf-java.jar" io.github.remixpc.cofre.Keygen
# COFRE_MASTER_KEY=...    (32 random bytes, Base64)
# COFRE_AEAD_KEYSET=...   (Tink keyset encrypted by the master key)
```

Set both as environment variables, or as `cofre.master-key` and `cofre.keysets.aead` (or `cofre.keysets.aead-file`). The app refuses to start if a keyset is missing. It also refuses a cleartext keyset unless `cofre.allow-cleartext-keyset=true`, which is meant for local development only.

`/actuator/health/cofre` shows the number of keys and the primary key id. It never shows key material.

## Limits

- Encrypted fields can't appear in `where` clauses, because every encryption of the same value is different. Searchable blind indexes are planned for v0.2.
- Use `@DynamicUpdate` on the entity. Without it, every update rewrites unchanged encrypted columns with fresh ciphertext.
- Text columns grow to about `4/3 × (bytes + 33) + 7` characters. The default length is 1024.
- **Protects against** leaked dumps and backups, SQL injection reads, and curious DBAs. **Doesn't protect against** a compromised application server, since keys live in its memory. It also doesn't stop values from being swapped between rows of the same column.

## Build

```sh
./mvnw verify   # needs Docker for the Postgres end-to-end tests
```

## Roadmap

- v0.2: blind index (`@BlindIndex`), deterministic encryption, Argon2id password hashing, file/stream encryption, tokens.
- v0.3: CLI (keygen, rotate, reencrypt), AWS, GCP and Vault KMS, per-person keys for crypto-shredding.
