package io.github.remixpc.cripta.spring;

import io.github.remixpc.cripta.FieldCipher;
import io.github.remixpc.cripta.Keysets;
import io.github.remixpc.cripta.MasterKey;
import io.github.remixpc.cripta.Purpose;
import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.health.contributor.HealthIndicator;
import org.springframework.boot.health.contributor.Status;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;

import java.nio.file.Files;
import java.nio.file.Path;

import static org.assertj.core.api.Assertions.assertThat;

class CriptaAutoConfigurationTest {
    private final ApplicationContextRunner runner = new ApplicationContextRunner()
            .withConfiguration(AutoConfigurations.of(CriptaAutoConfiguration.class));

    @Test
    void loadsEncryptedKeysetWithMasterKey() {
        String master = MasterKey.generateBase64();
        String json = Keysets.toEncryptedJson(Keysets.generate(Purpose.AEAD), MasterKey.fromBase64(master),
                Purpose.AEAD);

        runner.withPropertyValues("cripta.master-key=" + master, "cripta.keysets.aead=" + json)
                .run(ctx -> {
                    FieldCipher cipher = ctx.getBean(FieldCipher.class);
                    assertThat(cipher.decrypt(cipher.encrypt("x", "c"), "c")).isEqualTo("x");
                    HealthIndicator health = ctx.getBean("criptaHealthIndicator", HealthIndicator.class);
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

        runner.withPropertyValues("cripta.master-key=" + master, "cripta.keysets.aead-file=" + file)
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

        runner.withPropertyValues("cripta.keysets.aead=" + json)
                .run(ctx -> assertThat(ctx).hasFailed());
        runner.withPropertyValues("cripta.keysets.aead=" + json, "cripta.allow-cleartext-keyset=true")
                .run(ctx -> assertThat(ctx).hasSingleBean(FieldCipher.class));
    }
}
