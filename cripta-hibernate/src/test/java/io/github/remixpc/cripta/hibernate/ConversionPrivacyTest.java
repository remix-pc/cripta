package io.github.remixpc.cripta.hibernate;

import io.github.remixpc.cripta.CriptaException;
import org.junit.jupiter.api.Test;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class ConversionPrivacyTest {
    record Input(int quantity) {}
    static class Failing {
        public String getValue() { throw new IllegalArgumentException("CONVERSION_CANARY"); }
    }

    @Test
    void decryptedConversionErrorsAreSanitized() {
        for (var codec : new Codec[]{Codec.LOCAL_DATE, Codec.BIG_DECIMAL, Codec.INTEGER}) {
            assertThatThrownBy(() -> codec.fromText("CONVERSION_CANARY"))
                    .isInstanceOf(CriptaException.class).hasMessageNotContaining("CONVERSION_CANARY").hasNoCause();
        }
        for (var adapter : new JsonSupport[]{new JsonSupport.Jackson3Json(null), new JsonSupport.Jackson2Json(null)}) {
            assertThatThrownBy(() -> adapter.read("{\"quantity\":\"CONVERSION_CANARY\"}", Input.class))
                    .isInstanceOf(CriptaException.class).hasMessageNotContaining("CONVERSION_CANARY").hasNoCause();
            assertThatThrownBy(() -> adapter.write(new Failing()))
                    .isInstanceOf(CriptaException.class).hasMessageNotContaining("CONVERSION_CANARY").hasNoCause();
        }
    }
}
