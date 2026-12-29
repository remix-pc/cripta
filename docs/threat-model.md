# Threat model for 2.0.0

In strict Spring mode, keep plaintext at the sender and recipient. Give the relay authenticated public keys only. Route sealed bytes through retries and dead letters. Headers, routing keys, sizes, timing and identifiers remain visible. Never copy sensitive values into them. A compromised endpoint or a serializer handed the original DTO can disclose plaintext.

## Field encryption in trusted applications

The following assumes the attacker lacks the keys. For the independent end-to-end transport, its visible metadata, trust assumptions and replay guarantees see [E2EE](e2ee.md).

See also the [privacy audit and deployment limits](auditoria-de-privacidade.md).

**Protects against:**

- **Leaked data at rest:** stolen database dumps, backups, replicas and disk images.
- **Reads that bypass the app:** SQL injection reads, curious DBAs and support staff, and SQL logs of encrypted binds. Plaintext migration jobs, raw query parameters and external database diagnostics need separate controls.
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

Keep plaintext, keys and subject IDs out of logs, exceptions and metrics. Jackson conversion failures are sanitized at the protected property boundary. Other serializers, framework handlers and application code need independent checks. Audit events hold entity ids, which may be personal data if you use natural keys.

**Security review (0.9):** the whole code base was reviewed for leaks in messages, context confusion, races and hostile input. Every parser was fuzzed with jqwik, and must fail with `CriptaException` (or `false`) on any input.
