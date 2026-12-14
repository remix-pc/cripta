package io.github.remixpc.cripta;

import org.junit.jupiter.api.Test;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class SearchTokensTest {
    final BlindIndexer indexer = new BlindIndexer(TestKeys.all());

    private String tokens(String value, SearchKind kind) {
        return indexer.searchTokens("Cliente.nome", value, kind, Normalize.FOLD, 3, 8, 8);
    }

    private boolean found(String value, String query, SearchKind kind) {
        String stored = tokens(value, kind);
        List<String> terms = indexer.searchTerms("Cliente.nome", query, kind, Normalize.FOLD, 3, 8, 8);
        return terms.stream().allMatch(t -> stored.contains(" " + t + " "));
    }

    @Test
    void wordPrefixesFindWordsByTheirStartIgnoringCaseAndAccents() {
        assertThat(found("José da Silva Araújo", "jos", SearchKind.WORD_PREFIXES)).isTrue();
        assertThat(found("José da Silva Araújo", "ARAU SIL", SearchKind.WORD_PREFIXES)).isTrue();
        assertThat(found("Ana Albuquerque", "albuquerquinho", SearchKind.WORD_PREFIXES)).isTrue(); // cut to 8: filter later
        assertThat(found("José da Silva Araújo", "mar", SearchKind.WORD_PREFIXES)).isFalse();
        assertThat(found("José da Silva Araújo", "ilv", SearchKind.WORD_PREFIXES)).isFalse();
    }

    @Test
    void prefixMatchesTheStartOfTheWholeValue() {
        assertThat(found("Maria Clara", "mari", SearchKind.PREFIX)).isTrue();
        assertThat(found("Maria Clara", "maria c", SearchKind.PREFIX)).isTrue();
        assertThat(found("Maria Clara", "clara", SearchKind.PREFIX)).isFalse();
    }

    @Test
    void wordsMatchWholeWordsOnly() {
        assertThat(found("rua das flores, recife", "recife flores", SearchKind.WORDS)).isTrue();
        assertThat(found("rua das flores, recife", "flor", SearchKind.WORDS)).isFalse();
    }

    @Test
    void tokensAreHexSortedAndHideOrder() {
        assertThat(tokens("ana bia", SearchKind.WORDS)).isEqualTo(tokens("bia ana", SearchKind.WORDS))
                .matches("( [0-9a-f]{16})+ ").doesNotContain("ana");
        assertThat(tokens(null, SearchKind.WORDS)).isNull();
    }

    @Test
    void searchIndexesAndBlindIndexesUseDifferentDomains() {
        String blind = indexer.index("Cliente.nome", "ana", Normalize.FOLD);
        assertThat(tokens("ana", SearchKind.WORDS)).doesNotContain(blind);
    }

    @Test
    void tooShortQueriesAreRejected() {
        assertThatThrownBy(() -> found("Maria", "ma", SearchKind.WORD_PREFIXES)).hasMessageContaining("at least 3");
        assertThatThrownBy(() -> found("Maria", "  ", SearchKind.PREFIX)).hasMessageContaining("at least 3");
    }
}
