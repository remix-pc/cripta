package io.github.remixpc.cripta.spring.data;

import io.github.remixpc.cripta.Keysets;
import io.github.remixpc.cripta.MasterKey;
import io.github.remixpc.cripta.Purpose;
import io.github.remixpc.cripta.spring.data.bad.BadApp;
import org.junit.jupiter.api.Test;
import org.springframework.boot.builder.SpringApplicationBuilder;

import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assertions.assertThat;

class UnsupportedBlindQueryTest {
    @Test
    void containingOnABlindIndexedPropertyFailsAtStartupWithAHint() {
        String master = MasterKey.generateBase64();
        String aead = Keysets.toEncryptedJson(Keysets.generate(Purpose.AEAD), MasterKey.fromBase64(master), Purpose.AEAD);
        String mac = Keysets.toEncryptedJson(Keysets.generate(Purpose.MAC), MasterKey.fromBase64(master), Purpose.MAC);

        Throwable failure = org.assertj.core.api.Assertions.catchThrowable(() -> new SpringApplicationBuilder(BadApp.class)
                .properties("cripta.security.strict-mode=false", "cripta.master-key=" + master, "cripta.keysets.aead=" + aead, "cripta.keysets.mac=" + mac,
                        "spring.datasource.url=jdbc:h2:mem:bad", "spring.jpa.hibernate.ddl-auto=create-drop",
                        "spring.main.banner-mode=off")
                .run());

        assertThat(failure).isNotNull();
        Throwable root = failure;
        while (root.getCause() != null) {
            root = root.getCause();
        }
        assertThat(root).hasMessageContaining("ContatoRepository.findByEmailContaining")
                .hasMessageContaining("CONTAINING").hasMessageContaining("@Query");
    }
}
