# LGPD: erasing a person

Deleting rows doesn't erase a person from backups, replicas and logs. Crypto-shredding does: encrypt their data with a key of their own, then delete the key.

```properties
cripta.subjects.enabled=true
```

```java
String laudo = subjects.encrypt(pacienteId, texto, "Laudo.texto");
subjects.forget(pacienteId);   // every value of this person, in every backup, is now noise
```

- **Where the keys live:** in `cripta_subject_key`, each one encrypted by the application AEAD keyset. Back this table up like the data, and make deletes final: restoring a deleted key from a backup brings the data back.
- **Other nodes:** they keep a key in memory for `cripta.subjects.cache-ttl`, 60 s by default. Keep it short, or broadcast the erasure (a message, an event) and call `subjects.evict(id)` on every node, which drops the key at once.
- **Subject ids:** they never appear in exception messages, because an id may itself be personal data, like a CPF. `SubjectForgottenException.subjectId()` returns it.
- **Audit:** with `cripta.audit.enabled=true`, every read and write of encrypted fields is recorded with who did it, never the values, so you can answer who accessed a person's data.
