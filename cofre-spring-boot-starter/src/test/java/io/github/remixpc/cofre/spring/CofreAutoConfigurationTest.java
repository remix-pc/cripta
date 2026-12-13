package io.github.remixpc.cofre.spring;

import io.github.remixpc.cofre.FieldCipher;
import io.github.remixpc.cofre.Keysets;
import io.github.remixpc.cofre.MasterKey;
import io.github.remixpc.cofre.Purpose;
import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.health.contributor.HealthIndicator;
import org.springframework.boot.health.contributor.Status;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;

import java.nio.file.Files;
import java.nio.file.Path;

import static org.assertj.core.api.Assertions.assertThat;

class CofreAutoConfigurationTest {
    private final ApplicationContextRunner runner = new ApplicationContextRunner()
            .withConfiguration(AutoConfigurations.of(CofreAutoConfiguration.class));

    @Test
    void loadsEncryptedKeysetWithMasterKey() {
        String master = MasterKey.generateBase64();
        String json = Keysets.toEncryptedJson(Keysets.generate(Purpose.AEAD), MasterKey.fromBase64(master),
                Purpose.AEAD);

        runner.withPropertyValues("cofre.master-key=" + master, "cofre.keysets.aead=" + json)
                .run(ctx -> {
                    FieldCipher cipher = ctx.getBean(FieldCipher.class);
                    assertThat(cipher.decrypt(cipher.encrypt("x", "c"), "c")).isEqualTo("x");
                    HealthIndicator health = ctx.getBean("cofreHealthIndicator", HealthIndicator.class);
                    assertThat(health.health().getStatus()).isEqualTo(Status.UP);
                    assertThat(health.health().getDetails().toString()).doesNotContain(master);
                });
    }

    @Test
    void loadsKeysetFromFile(@org.junit.jupiter.api.io.TempDir Path dir) throws Exception {
        String master = MasterKey.generateBase64();
        Path file = dir.resolve("aead.json");
        Files.writeString(file, Keysets.toEncryptedJson(Keysets.generate(Purpose.AEAD),
                MasterKey.fromBase64(master), Purpose.AEAD));

        runner.withPropertyValues("cofre.master-key=" + master, "cofre.keysets.aead-file=" + file)
                .run(ctx -> assertThat(ctx).hasSingleBean(FieldCipher.class));
    }

    @Test
    void failsWithoutKeyset() {
        runner.run(ctx -> assertThat(ctx).hasFailed()
                .getFailure().rootCause().hasMessageContaining("no AEAD keyset"));
    }

    @Test
    void refusesCleartextKeysetUnlessAllowed() {
        String json = Keysets.toCleartextJson(Keysets.generate(Purpose.AEAD));

        runner.withPropertyValues("cofre.keysets.aead=" + json)
                .run(ctx -> assertThat(ctx).hasFailed());
        runner.withPropertyValues("cofre.keysets.aead=" + json, "cofre.allow-cleartext-keyset=true")
                .run(ctx -> assertThat(ctx).hasSingleBean(FieldCipher.class));
    }
}
