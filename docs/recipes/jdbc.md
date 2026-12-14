# Spring Data JDBC and JdbcTemplate

**Spring Data JDBC**: add `cripta-spring-data-jdbc` next to the starter.

```java
@Table("paciente")
class Paciente {
  @Id Long id;
  @io.github.remixpc.cripta.jdbc.Encrypted String cpf;   // String and byte[]
}
```

- **On save:** a copy of the entity is encrypted and written. Your object never holds ciphertext, and it still receives the generated id.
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

**JdbcTemplate**: call `FieldCipher` directly, with the same context you would use in JPA:

```java
jdbc.update("insert into paciente (cpf) values (?)", cipher.encrypt(cpf, "Paciente.cpf"));
String cpf = cipher.decrypt(rs.getString("cpf"), "Paciente.cpf");
```
