# Getting started with Cripta 2.0.0

Use JDK 21. For local development before publication, run `./mvnw install` from the repository root with Docker running. Use `.\mvnw.cmd install` on Windows. Keep all Cripta artifacts at 2.0.0.

## End-to-end delivery

For standalone Java add `io.github.remix-pc:cripta-e2ee:2.0.0`. Follow [device provisioning and delivery](e2ee.md) to enroll authenticated public keys, restrict routes and configure durable replay protection. Seal at the sender before publishing. Forward only verified bytes. Open at the authorized recipient.

For Spring Boot 4 add the starter below. Each process needs one role and the corresponding bean. For example, a relay uses the following configuration.

```properties
cripta.e2ee.role=relay
```

Provide a `Relay` bean constructed with `new Relay(devices, Clock.systemUTC(), route)` using the public device directory and an explicit route allowlist. Leave strict mode enabled. Keep field keys, private keys, plaintext DTOs and sensitive headers off this process.

### Spring Boot dependency

```xml
<dependency>
  <groupId>io.github.remix-pc</groupId>
  <artifactId>cripta-spring-boot-starter</artifactId>
  <version>2.0.0</version>
</dependency>
```

## Field encryption in a trusted application

Use the starter above in a separate process. Supply `CRIPTA_MASTER_KEY` from a secret manager (32 random bytes in Base64). Run keygen in a protected terminal and store the encrypted keysets in your secret manager.

```sh
java -jar cripta-cli/target/cripta-cli-2.0.0-all.jar keygen
```

```properties
cripta.security.strict-mode=false
cripta.master-key=${CRIPTA_MASTER_KEY}
cripta.keysets.aead=${CRIPTA_AEAD_KEYSET}
cripta.keysets.mac=${CRIPTA_MAC_KEYSET}
```

The app refuses to start without its keys and never accepts cleartext keysets unless `cripta.allow-cleartext-keyset=true`, which is for tests only.

### KMS option

Replace the master key setting with `cripta.kms-uri=${CRIPTA_KMS_URI}`. Set `CRIPTA_KMS_URI` for the CLI too. Add the matching `cripta-kms-aws`, `cripta-kms-gcp`, `cripta-kms-azure` or `cripta-kms-vault` dependency to the app. For the CLI, put the provider and its runtime dependencies in a trusted `lib/` directory. On Windows replace the classpath separator `:` with `;`.

```sh
java -cp "cripta-cli/target/cripta-cli-2.0.0-all.jar:lib/*" io.github.remixpc.cripta.cli.CriptaCli keygen
```

### Encrypt a field

```java
@Entity @DynamicUpdate @EntityListeners(CriptaListener.class)
class Cliente {
  @Id @GeneratedValue Long id;
  @Encrypted @Column(length = 512) String cpf;
}
```

The column holds `cripta1:...`, the entity holds the CPF. The value is bound to `Cliente.cpf`, so a ciphertext copied from another column fails to decrypt.

With Actuator enabled and restricted to authorized operators, `GET /actuator/health/cripta` shows the loaded keysets and a self-test. With `management.endpoints.web.exposure.include=cripta`, `GET /actuator/cripta` shows each encrypted column and which keys its values use.

See also [search](recipes/search.md), [rotation](recipes/rotation.md), [threat model](threat-model.md).
