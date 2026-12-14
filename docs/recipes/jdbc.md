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
- **Limits:** only fields of the aggregate root are handled, and derived queries can't match encrypted columns. Tenant keys work with `CriptaTenant`.

**JdbcTemplate**: call `FieldCipher` directly, with the same context you would use in JPA:

```java
jdbc.update("insert into paciente (cpf) values (?)", cipher.encrypt(cpf, "Paciente.cpf"));
String cpf = cipher.decrypt(rs.getString("cpf"), "Paciente.cpf");
```
