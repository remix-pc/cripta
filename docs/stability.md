# API stability in 2.0.0

cripta follows [semantic versioning](https://semver.org) from 1.0.0: breaking changes to the stable API or to stored formats only in a major release.

**Stable:**

- **Stored formats:** `cripta1:`, `cripta1d:`, `cripta1s:`, `cripta1t:`, the binary `0x01`/`0x02` formats, blind index values, search tokens, row tags, signed tokens and Argon2 hashes. `CompatibilityVectorsTest` keeps values written by 0.9 with fixed keys and checks that every build still reads them and computes the same indexes. One exception, for security: since 1.3 `@JsonEncrypted` binds values to `json:` + the context, and reads values written before only with `cripta.json.accept-legacy-context` (see [migration](migration.md)).
- **The public API** of `cripta-core`, the annotations (`@Encrypted` for JPA and for Spring Data JDBC, `@BlindIndex`, `@RowTag`, `@JsonEncrypted`), `CriptaRegistry`, and the `cripta.*` properties.

**`@Experimental`, may change in a minor release:** these features are new and still settling, and each change is listed in the release notes.

- The experimental `cripta-e2ee` and `cripta-envelope` APIs and wire format
- `@SearchIndex`, `SearchKind` and `SearchIndexes`
- `CriptaAudit`
- `ColumnMigrator.reindexSearch`
- `cripta-quarkus` (new in 1.1), and `CriptaRotation` (new in 1.2)
- the `/actuator/cripta` response shape

**`@Internal`, not API:** these are public only so cripta's own modules can share them. Don't use them.

- `JsonSupport`
- `RelationalEncryption`
- `EncryptedColumn`
- `BlindIndexes.indexFieldFor`
- anything package-private
