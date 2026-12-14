# API stability

**Frozen for 1.0, changed only in a major release:**

- **Stored formats:** `cripta1:`, `cripta1d:`, `cripta1s:`, `cripta1t:`, the binary `0x01`/`0x02` formats, blind index values, search tokens, row tags, signed tokens and Argon2 hashes. `CompatibilityVectorsTest` keeps values written by 0.9 with fixed keys and checks that every build still reads them and computes the same indexes.
- **The public API** of `cripta-core`, the annotations (`@Encrypted`, `@BlindIndex`, `@RowTag`, `@JsonEncrypted`), `CriptaRegistry`, and the `cripta.*` properties.

**`@Experimental`, may change in a minor release:** these features are new and still settling, and each change is listed in the release notes.

- `@SearchIndex`, `SearchKind` and `SearchIndexes`
- `CriptaAudit`
- `CriptaObservers`
- `KeyWrapStatus`
- the `/actuator/cripta` response shape

**`@Internal`, not API:** these are public only so cripta's own modules can share them. Don't use them.

- `JsonSupport`
- `EncryptedColumn`
- `BlindIndexes.indexFieldFor`
- anything package-private
