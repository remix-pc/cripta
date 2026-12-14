# Quarkus

Add the extension (Quarkus 3.40, Hibernate ORM 7.4):

```xml
<dependency>
  <groupId>io.github.remix-pc</groupId>
  <artifactId>cripta-quarkus</artifactId>
  <version>1.1.0</version>
</dependency>
```

```properties
cripta.master-key=${CRIPTA_MASTER_KEY}
cripta.keysets.aead=${CRIPTA_AEAD_KEYSET}
cripta.keysets.mac=${CRIPTA_MAC_KEYSET}      # optional: @BlindIndex, @RowTag, signed tokens
```

The property names are the same as in Spring Boot, and keysets also come from the `CRIPTA_<PURPOSE>_KEYSET` variables. Entities use the JPA annotations (`@Encrypted`, `@BlindIndex`, `@RowTag`, `@EntityListeners(CriptaListener.class)`), and the same columns can be read by a Spring app.

```java
@Inject FieldCipher cipher;          // also DeterministicCipher, BlindIndexer, PasswordHasher, TokenService, StreamCipher
```

- **Fails fast:** without an AEAD keyset, the app does not start.
- **Supported in 1.1:** JVM mode. Native images are not tested yet, because Tink needs reflection configuration.
- **Not in the extension yet:** tenant keys, per-person keys and the rotation endpoint. Use `ColumnMigrator` or the `cripta` CLI for rotation.
- **Quarkus 4.0:** not supported yet. It ships Hibernate ORM 8.0, which is still a release candidate.
