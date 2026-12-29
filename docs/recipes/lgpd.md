# LGPD: erasing a person

For trusted Spring applications using the 2.0.0 starter, set `cripta.security.strict-mode=false`. Keep [relays](../e2ee.md) separate.

Deleting a subject key only protects values encrypted with it once every usable key copy is gone. Account separately for logs, indexes, exports, cached plaintext and backups.

```properties
cripta.subjects.enabled=true
```

```java
String laudo = subjects.encrypt(pacienteId, texto, "Laudo.texto");
subjects.forget(pacienteId);
```

- **Where the keys live:** in `cripta_subject_key`, each one encrypted by the application AEAD keyset. Back this table up like the data, and make deletes final: restoring a deleted key from a backup brings the data back.
- **Other nodes:** they keep a key in memory for `cripta.subjects.cache-ttl`, 60 s by default. Keep it short, or broadcast the erasure (a message, an event) and call `subjects.evict(id)` on every node, which drops the key at once.
- **Subject ids:** they never appear in exception messages, because an id may itself be personal data, like a CPF. `SubjectForgottenException.subjectId()` returns it.
- **Audit** records the action, entity and field names by default. Use a protected custom audit sink for authorized identity tracking.
