# cripta

Field-level encryption for Java, JPA and Spring Boot, built on Google Tink. Encrypted columns, search on encrypted data, per-tenant and per-person keys, key rotation without downtime, passwords, files and signed tokens.

- [Getting started](getting-started.md): add the starter, create keys, encrypt your first field.
- Recipes:
  - [LGPD: erasing a person](recipes/lgpd.md)
  - [Multi-tenant apps](recipes/multi-tenant.md)
  - [Rotating keys](recipes/rotation.md)
  - [Searching encrypted data](recipes/search.md)
  - [Spring Data JDBC, R2DBC and JdbcTemplate](recipes/jdbc.md)
  - [Quarkus](recipes/quarkus.md)
- [Threat model](threat-model.md): what cripta protects against, and what it doesn't.
- [API stability](stability.md): what is frozen for 1.0.
- [Migrating to 1.0](migration.md)
- [Publishing to Maven Central](publishing.md)
