# Searching encrypted data

For trusted Spring applications using the 2.0.0 starter, set `cripta.security.strict-mode=false`. Keep [relays](../e2ee.md) separate. Treat index values as sensitive metadata and restrict access to them.

| Need | Use | Reveals |
|---|---|---|
| `where email = ?`, case-insensitive | `@BlindIndex` | which rows hold equal values |
| `where cpf = ?`, unique constraints | `@Encrypted(mode = DETERMINISTIC)` | which rows hold equal values |
| starts with / contains words | `@SearchIndex` | rows sharing prefixes or words; roughly the length |
| ranges, sorting, `like '%x%'` | not possible on encrypted data | — |

```java
@Encrypted private String nome;
@SearchIndex(of = "nome") @Column(length = 2048) private String nomeSearch;

List<Cliente> findByNomeContaining(String words);   // "mar sil" finds "Maria da Silva"
```

- **Who it suits:** names and addresses. Don't search secrets, or fields with few distinct values such as sex, state or yes/no: equal tokens reveal them.
- **False positives:** queries are cut at 8 characters, so the database returns some extra rows. cripta decrypts them and drops the ones that don't match before returning, which is also why counts and `Top` are computed after loading.
- **Queries by hand:** build the conditions with `SearchIndexes.likePatterns(...)` and filter the results with `SearchIndexes.matches(...)`.
