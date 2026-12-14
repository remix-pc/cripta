package io.github.remixpc.cripta;

import org.junit.jupiter.api.Test;

import java.util.Arrays;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

class RowTaggerTest {
    final StaticKeyProvider keys = TestKeys.all();
    final RowTagger tagger = new RowTagger(keys);
    final List<byte[]> values = Arrays.asList("111".getBytes(), null, new byte[]{1});

    @Test
    void verifiesOnlyTheSameRowAndValues() {
        String tag = tagger.tag("Cliente", 1L, values);

        assertThat(tag).hasSize(43);
        assertThat(tagger.verify(tag, "Cliente", 1L, values)).isTrue();
        assertThat(tagger.verify(tag, "Cliente", 2L, values)).isFalse();
        assertThat(tagger.verify(tag, "Paciente", 1L, values)).isFalse();
        assertThat(tagger.verify(tag, "Cliente", 1L, Arrays.asList("222".getBytes(), null, new byte[]{1}))).isFalse();
        assertThat(tagger.verify(tag, "Cliente", 1L, Arrays.asList("111".getBytes(), new byte[0], new byte[]{1}))).isFalse();
        assertThat(tagger.verify(null, "Cliente", 1L, values)).isFalse();
        assertThat(tagger.verify("not base64!", "Cliente", 1L, values)).isFalse();
    }

    @Test
    void oldTagsVerifyAfterRotation() {
        String tag = tagger.tag("Cliente", 1L, values);
        StaticKeyProvider rotated = StaticKeyProvider.builder()
                .keyset(Purpose.MAC, Keysets.rotate(keys.keyset(Purpose.MAC), Purpose.MAC)).build();
        RowTagger newTagger = new RowTagger(rotated);

        assertThat(newTagger.verify(tag, "Cliente", 1L, values)).isTrue();
        assertThat(newTagger.tag("Cliente", 1L, values)).isNotEqualTo(tag);
    }
}
