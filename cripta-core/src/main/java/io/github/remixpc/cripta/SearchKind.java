package io.github.remixpc.cripta;

/**
 * What a search index can answer. Each kind stores a set of keyed hashes (tokens) next to the encrypted value; more
 * tokens answer more queries and also reveal more: rows that share a token share that prefix or word.
 */
@io.github.remixpc.cripta.Experimental
public enum SearchKind {
    /** "Starts with": one token per prefix of the whole value, from {@code minLength} to {@code maxLength}. */
    PREFIX,
    /** Whole words: one token per distinct word. Finds rows that contain all the words searched for. */
    WORDS,
    /** Autocomplete by word: one token per prefix of each word. Finds "mar sil" in "Maria da Silva". */
    WORD_PREFIXES
}
