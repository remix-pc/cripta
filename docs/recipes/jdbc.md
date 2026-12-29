# Spring Data JDBC, R2DBC and JdbcTemplate

For trusted Spring applications using the 2.0.0 starter, set `cripta.security.strict-mode=false`. Keep [relays](../e2ee.md) separate.

**Spring Data JDBC**: add `cripta-spring-data-jdbc` next to the starter.

```java
@Table("paciente")
class Paciente {
  @Id Long id;
  @io.github.remixpc.cripta.jdbc.Encrypted String cpf;   // String and byte[]
}
```

- **On save:** a copy of the entity is encrypted and written. Use the entity returned by `save` for the generated id. Keep plaintext instances out of logs and message queues.
- **On load:** values are decrypted, and records are supported.
- **Same format as JPA:** both can read the same columns.
- **Nested objects:** fields in embedded objects, child entities, and lists, sets and maps of them are handled too. Their context is `SimpleClassName.field` of the class that declares them.
- **Other types:** Spring Data JDBC converts each column to the field's type before any callback runs, and has no per-field converters, so only `String` and `byte[]` can be encrypted. Keep dates and numbers as text:

  ```java
  @Encrypted String nascimento;                                   // "1990-05-01", encrypted
  LocalDate nascimento() { return nascimento == null ? null : LocalDate.parse(nascimento); }
  ```

  Use `toString()` for `LocalDate`, `Instant`, `Integer` and `Long`, and `toPlainString()` for `BigDecimal`. That is the text the JPA module encrypts, so the columns stay readable from both.
- **Limits:** derived queries can't match encrypted columns. Tenant keys work with `CriptaTenant`.

**Spring Data R2DBC** (reactive): add `cripta-spring-data-r2dbc`. It uses the same `@Encrypted` (`io.github.remixpc.cripta.jdbc.Encrypted`), the same column format and the same rules: only root fields, because R2DBC has no embedded objects or child entities. With tenant keys, put the tenant in the Reactor context, since thread-locals don't follow reactive chains:

```java
repo.save(fatura).contextWrite(CriptaR2dbcCallbacks.tenant("acme"));
```

Tenant keys are kept in a table read over JDBC, so they need a `DataSource` next to R2DBC.

**JdbcTemplate**: call `FieldCipher` directly, with the same context you would use in JPA:

```java
jdbc.update("insert into paciente (cpf) values (?)", cipher.encrypt(cpf, "Paciente.cpf"));
String cpf = cipher.decrypt(rs.getString("cpf"), "Paciente.cpf");
```
