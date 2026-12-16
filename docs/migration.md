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
| ≤ 1.2 | `@JsonEncrypted` values are bound to `json:` + the context, so a DTO no longer accepts values of a database column with the same name. JSON written by ≤ 1.2 and still stored (caches, queues, outbox tables) fails to decrypt: **clear it**, or set `cripta.json.accept-legacy-context=true` (or `new CriptaJacksonModule(cipher, true)`) until it has been rewritten, then turn it off. Database columns are not affected. |
| ≤ 1.2 | `vault-transit://` refuses a plain `http://` `VAULT_ADDR` unless it is a loopback address. Use `https://`, or set `CRIPTA_VAULT_ALLOW_HTTP=true` on a trusted network. |
| ≤ 1.2 | Keysets with other parameters than cripta's (e.g. AES-128, HMAC with 16-byte tags) stop the app at start-up. Set `cripta.allow-nonstandard-keysets=true` (`CRIPTA_ALLOW_NONSTANDARD_KEYSETS=true`), run `cripta rotate`, re-encrypt (or re-index), remove the old key, then turn the setting off. |
| ≤ 1.2 | `FieldCipher` refuses contexts of the form `<name>\|<number>:...`. Rename such a context, and re-encrypt its column with the new name. |
| ≤ 1.2 | Row tags written by 1.3 bind the id's type: 1.2 nodes cannot verify them. Upgrade every node before writing, as for any rolling upgrade. 1.3 still verifies tags written before. |
| any | Turn on `cripta.tenants.strict` once all tenant data is under tenant keys. |
