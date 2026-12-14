# Threat model

**Protects against:**

- **Leaked data at rest:** stolen database dumps, backups, replicas and disk images.
- **Reads that bypass the app:** SQL injection reads, curious DBAs and support staff, and SQL logs (bound values are already ciphertext).
- **Moved values:** a value moved to another column fails, because values are bound to `Entity.field`. With `@RowTag`, a value moved to another row of the same column fails too. With tenant keys, so does a value moved to another tenant.
- **Changed values:** any change to a ciphertext fails (AES-GCM is authenticated).
- **Planted password hashes:** stored hashes with huge Argon2 parameters, planted to exhaust memory, are rejected before they are parsed.
- **Values pasted from the cache:** values copied from the second-level cache into a column don't decrypt, because they use a context of their own.

**Doesn't protect against:**

- **A compromised application server:** the keys are in its memory, so an attacker there can read everything the app can.
- **Equality leaks:** deterministic fields and blind indexes reveal which rows hold equal values. Search indexes reveal shared prefixes and words, and roughly the length.
- **Row swaps without `@RowTag`:** values can be swapped between rows of the same column.
- **Rolled-back keys:** restoring a deleted subject or tenant key from a backup brings that person's or tenant's data back.
- **Metadata:** the length of values, and which rows exist, are visible.

**What cripta never puts in logs, exceptions or metrics:** plaintext, keys, or subject ids. Audit events hold entity ids, which may be personal data if you use natural keys.

**Security review (0.9):** the whole code base was reviewed for leaks in messages, context confusion, races and hostile input. Every parser was fuzzed with jqwik, and must fail with `CriptaException` (or `false`) on any input.
