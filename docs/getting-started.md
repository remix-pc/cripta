# Getting started

**1. Add the starter** (Spring Boot 4, Java 21):

```xml
<dependency>
  <groupId>io.github.remix-pc</groupId>
  <artifactId>cripta-spring-boot-starter</artifactId>
  <version>1.0.0</version>
</dependency>
```

**2. Create keys.** A master key, kept in a secret manager or a KMS, encrypts one keyset per purpose:

```sh
java -jar cripta-cli.jar keygen        # all purposes; prints a master key too if CRIPTA_MASTER_KEY is not set
```

```properties
cripta.master-key=${CRIPTA_MASTER_KEY}          # or cripta.kms-uri=aws-kms://arn:...
cripta.keysets.aead=${CRIPTA_AEAD_KEYSET}
cripta.keysets.mac=${CRIPTA_MAC_KEYSET}
```

The app refuses to start without its keys and never accepts cleartext keysets unless `cripta.allow-cleartext-keyset=true`, which is for tests only.

**3. Encrypt a field:**

```java
@Entity @DynamicUpdate @EntityListeners(CriptaListener.class)
class Cliente {
  @Id @GeneratedValue Long id;
  @Encrypted @Column(length = 512) String cpf;
}
```

The column holds `cripta1:...`, the entity holds the CPF. The value is bound to `Cliente.cpf`, so a ciphertext copied from another column fails to decrypt.

**4. Check it:** `GET /actuator/health/cripta` shows the loaded keysets and a self-test. With `management.endpoints.web.exposure.include=cripta`, `GET /actuator/cripta` shows each encrypted column and which keys its values use.

Next: [search](recipes/search.md), [rotation](recipes/rotation.md), [threat model](threat-model.md).
