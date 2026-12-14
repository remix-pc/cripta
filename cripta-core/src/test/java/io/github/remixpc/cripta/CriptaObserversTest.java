package io.github.remixpc.cripta;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class CriptaObserversTest {
    final List<String> events = new ArrayList<>();

    @AfterEach
    void reset() {
        CriptaObservers.register(null);
    }

    @Test
    void recordsOneEventPerOperationWithOutcomeOnly() {
        CriptaObservers.register((p, op, ok) -> events.add(p + "." + op + "=" + ok));
        StaticKeyProvider keys = TestKeys.all();
        FieldCipher field = new FieldCipher(keys);
        String ct = field.encrypt("segredo", "c");
        field.decrypt(ct, "c");
        assertThatThrownBy(() -> field.decrypt(ct, "outro")).isInstanceOf(CriptaException.class);
        new RowTagger(keys).verify("x", "E", 1, List.of());

        assertThat(events).containsExactly("field.encrypt=true", "field.decrypt=true", "field.decrypt=false",
                "row_tag.verify=false");
        assertThat(String.join(",", events)).doesNotContain("segredo");
    }

    @Test
    void aBrokenObserverNeverBreaksEncryption() {
        CriptaObservers.register((p, op, ok) -> {
            throw new IllegalStateException("metrics down");
        });
        FieldCipher field = new FieldCipher(TestKeys.all());

        assertThat(field.decrypt(field.encrypt("x", "c"), "c")).isEqualTo("x");
    }
}
