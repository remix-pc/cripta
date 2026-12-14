package io.github.remixpc.cripta.hibernate;

import io.github.remixpc.cripta.Normalize;
import io.github.remixpc.cripta.SearchKind;

import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;

/**
 * Marks a {@code String} field that holds the search tokens of another (usually {@code @Encrypted}) field, for
 * "starts with" and word searches. {@link CriptaListener} fills it on persist and update.
 *
 * <pre>{@code
 * @Encrypted private String nome;
 *
 * @SearchIndex(of = "nome", kind = SearchKind.WORD_PREFIXES)
 * @Column(length = 2048) private String nomeSearch;
 *
 * repo.findByNomeContaining("mar sil");   // Spring Data, see the starter
 * }</pre>
 *
 * <p>Leaks more than a blind index: rows that share a prefix or a word share a token, and the number of tokens
 * hints at the length of the value. Results can include false positives, which cripta's Spring Data support filters
 * after decrypting; use {@link SearchIndexes#matches} when you query by hand.
 */
@Retention(RetentionPolicy.RUNTIME)
@Target(ElementType.FIELD)
@io.github.remixpc.cripta.Experimental
public @interface SearchIndex {
    /** Name of the field (in the same entity) whose value is indexed. */
    String of();

    /** What can be searched: word prefixes (default), whole words, or prefixes of the whole value. */
    /** What can be searched. Defaults to prefixes of each word. */
    SearchKind kind() default SearchKind.WORD_PREFIXES;

    /** Applied to the value and to queries. FOLD ignores case, accents and extra spaces. */
    Normalize normalize() default Normalize.FOLD;

    /** Shortest prefix that can be searched. Shorter prefixes would leak too much. */
    int minLength() default 3;

    /** Longest prefix stored; longer queries are cut and filtered after decrypting. */
    int maxLength() default 8;

    /** Token size in bytes (4 to 16). Smaller leaks less and stores less, with more false positives. */
    int bytes() default 8;

    /** Index name, which separates the HMAC domain. Defaults to {@code "SimpleEntityName.of"}. */
    String name() default "";
}
