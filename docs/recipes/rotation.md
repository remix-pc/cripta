# Rotating keys

Tink keysets hold several keys. The primary key encrypts; all of them decrypt. Rotating means adding a new primary key, re-encrypting the old values, and finally removing the old key.

1. **Add a primary key:** `cripta rotate aead`, then deploy the new keyset. Old values keep decrypting.
2. **Re-encrypt without downtime:** `POST /actuator/cripta` starts a background job. It works batch by batch, and rows the app changes in the meantime are skipped, never overwritten. The same job re-wraps tenant and subject keys with the new AEAD key.
3. **Check:** `GET /actuator/cripta` shows `onOlderKeys` per column and `ownerKeys`. When everything is at 0, remove the old key from the keyset.

**Blind indexes and deterministic values** depend on the MAC and DAEAD keys. After rotating those keysets, run `cripta reindex` (or `ColumnMigrator.reindex`), or lookups stop finding old rows. Search indexes have no batch reindex yet: their tokens use the MAC keyset too, so after rotating it old rows stop matching searches until each one is written again. If you use `@SearchIndex`, plan that rewrite before rotating MAC.

**Cached entities:** values in the second-level cache use the application AEAD key, so clear the cache after removing an old key.
