# Rotating field keys in 2.0.0

Use this procedure in a trusted application. Spring Boot requires `cripta.security.strict-mode=false` for field encryption. For device keys follow [E2EE provisioning and revocation](../e2ee.md).

## Rotate the primary key

Supply the existing encrypted keyset through `CRIPTA_AEAD_KEYSET` or `--in` and configure its master key. For KMS use the [provider classpath](../getting-started.md#kms-option). Capture the resulting keyset in a secret manager without logging the output.

```sh
java -jar cripta-cli/target/cripta-cli-2.0.0-all.jar rotate AEAD
```

Coordinate readers and writers so every reader can use the new key before writers switch. Pause writes if necessary. Retain the old keys during migration. Restrict Actuator access to authorized operators.

## Migrate and check

- For AEAD or DAEAD, send `POST /actuator/cripta` with `{"job":"reencrypt"}`. This rewrites encrypted columns, including deterministic fields. The job also rewraps tenant and subject keys under the primary AEAD key. Retry rows skipped due to concurrent writes.
- For MAC, send `POST /actuator/cripta` with `{"job":"reindex"}` to rebuild blind and search indexes. Coordinate lookups during the transition. For manual migrations use `ColumnMigrator.reindex` and `ColumnMigrator.reindexSearch` for the respective columns.
- Review `GET /actuator/cripta` for job status, indexes, `onOlderKeys` and `ownerKeys`. Verify all writers have switched and invalidate stale caches on every node. Check external stores, backups, queued messages, row tags and outstanding tokens separately before retiring any key. Removing the last usable key can make recovery impossible.

See also [tenant rotation](multi-tenant.md).
