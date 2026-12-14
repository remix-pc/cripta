# Rotating keys

Tink keysets hold several keys. The primary key encrypts; all of them decrypt. Rotating means adding a new primary key, re-encrypting the old values, and finally removing the old key.

1. **Add a primary key:** `cripta rotate aead`, then deploy the new keyset. Old values keep decrypting.
2. **Re-encrypt without downtime:** `POST /actuator/cripta` starts a background job. It works batch by batch, and rows the app changes in the meantime are skipped, never overwritten. The same job re-wraps tenant and subject keys with the new AEAD key.
3. **Check:** `GET /actuator/cripta` shows `onOlderKeys` per column and `ownerKeys`. When everything is at 0, remove the old key from the keyset.

**Blind indexes and search indexes** depend on the MAC key. After rotating the MAC keyset, `POST /actuator/cripta` with the body `{"job":"reindex"}` recomputes every `@BlindIndex` and `@SearchIndex` column in the background, from the encrypted source, with tenant keys handled. `GET /actuator/cripta` lists them under `indexes`. Without the actuator, run `cripta reindex` (or `ColumnMigrator.reindex`), or lookups stop finding old rows. Deterministic values depend on the DAEAD key and are re-encrypted by the normal job. Search indexes use the MAC keyset too: run `cripta reindex-search` (or `ColumnMigrator.reindexSearch`) for each `@SearchIndex` column. Both commands take `--tenant-column` when some values use tenant keys.

**Cached entities:** values in the second-level cache use the application AEAD key, so clear the cache after removing an old key.
