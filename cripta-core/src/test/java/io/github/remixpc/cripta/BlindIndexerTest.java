package io.github.remixpc.cripta;

import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class BlindIndexerTest {
    private final BlindIndexer indexer = new BlindIndexer(TestKeys.all());

    @Test
    void stableAndNormalized() {
        String a = indexer.index("Cliente.email", "  Maria@X.com ", Normalize.LOWER_TRIM);

        assertThat(a).hasSize(22).isEqualTo(indexer.index("Cliente.email", "maria@x.com", Normalize.LOWER_TRIM));
        assertThat(indexer.index("Cliente.cpf", "123.456.789-09", Normalize.DIGITS_ONLY))
                .isEqualTo(indexer.index("Cliente.cpf", "12345678909", Normalize.DIGITS_ONLY));
    }

    @Test
    void indexesAreIndependent() {
        assertThat(indexer.index("A.x", "v", Normalize.NONE)).isNotEqualTo(indexer.index("B.x", "v", Normalize.NONE));
        assertThat(indexer.index("A.x", "v", Normalize.NONE)).isNotEqualTo(indexer.index("A.x", "w", Normalize.NONE));
    }

    @Test
    void otherKeyGivesOtherIndex() {
        assertThat(new BlindIndexer(TestKeys.all()).index("A.x", "v", Normalize.NONE))
                .isNotEqualTo(indexer.index("A.x", "v", Normalize.NONE));
    }

    @Test
    void sizeIsConfigurableAndBounded() {
        assertThat(indexer.index("A.x", "v", Normalize.NONE, 8)).hasSize(11);
        assertThatThrownBy(() -> indexer.index("A.x", "v", Normalize.NONE, 4)).isInstanceOf(CriptaException.class);
        assertThat(indexer.index("A.x", null, Normalize.NONE)).isNull();
    }
}
