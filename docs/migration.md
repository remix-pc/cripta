# Migrating to 1.0

Stored data needs no migration: every format written since 0.1 is still read. Changes to code and configuration:

| From | Change |
|---|---|
| ≤ 0.5 | `@JsonEncrypted` moved to `io.github.remixpc.cripta.JsonEncrypted`. |
| ≤ 0.6 | The groupId is now `io.github.remix-pc` (Java packages are unchanged). |
| ≤ 0.8 | Second-level cache entries now use their own context. **Clear the second-level cache when upgrading**: entries written by older versions will fail to decrypt. |
| ≤ 0.8 | `SubjectForgottenException` no longer puts the subject id in its message; use `subjectId()`. |
| ≤ 0.8 | `PasswordHasher.verify` returns `false` for stored hashes costing more than 4× the current parameters. |
| 0.9 | Nothing breaking. |
| any | Turn on `cripta.tenants.strict` once all tenant data is under tenant keys. |
