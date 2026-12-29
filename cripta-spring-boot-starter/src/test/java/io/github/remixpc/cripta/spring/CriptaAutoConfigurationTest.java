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
    private final ApplicationContextRunner defaults = new ApplicationContextRunner()
            .withConfiguration(AutoConfigurations.of(CriptaAutoConfiguration.class, StrictAutoConfiguration.class));
    private final ApplicationContextRunner runner = defaults.withPropertyValues("cripta.security.strict-mode=false");

    @Test
    void relayHasNoFieldDecryptionOrLegacySettings() throws Exception {
        var directory = new io.github.remixpc.cripta.e2ee.DeviceDirectory();
        defaults.run(ctx -> assertThat(ctx).hasFailed());
        var strict = defaults.withPropertyValues("cripta.e2ee.role=relay");
        strict.run(ctx -> assertThat(ctx).hasFailed());
        var relay = strict.withBean(io.github.remixpc.cripta.e2ee.Relay.class,
                () -> new io.github.remixpc.cripta.e2ee.Relay(directory, java.time.Clock.systemUTC(), (a,b) -> false));
        relay.run(ctx -> assertThat(ctx).hasNotFailed().doesNotHaveBean(FieldCipher.class)
                .doesNotHaveBean(io.github.remixpc.cripta.BlindIndexer.class));
        relay.withPropertyValues("cripta.security.strict-mode=typo").run(ctx -> assertThat(ctx).hasFailed());
        var secret = io.github.remixpc.cripta.e2ee.DeviceKeys.DECRYPTION.generate();
        relay.withBean(com.google.crypto.tink.KeysetHandle.class, () -> secret)
                .run(ctx -> assertThat(ctx).hasFailed());
        relay.withPropertyValues("cripta.json.accept-legacy-context=true").run(ctx -> assertThat(ctx).hasFailed());
        relay.withPropertyValues("cripta.keysets.daead=forbidden").run(ctx -> assertThat(ctx).hasFailed());
    }

    @Test
    void annotationBlindMapperCannotReadConfigurationSecrets() {
        var settings = new CriptaProperties();
        settings.setMasterKey("SETTINGS_CANARY");
        settings.getPassword().setPepper("SETTINGS_CANARY");
        settings.setKmsUri("SETTINGS_CANARY");
        settings.getKeysets().setAead("SETTINGS_CANARY");
        var mapper = tools.jackson.databind.json.JsonMapper.builder()
                .disable(tools.jackson.databind.MapperFeature.USE_ANNOTATIONS)
                .changeDefaultVisibility(v -> v.with(com.fasterxml.jackson.annotation.JsonAutoDetect.Visibility.ANY))
                .disable(tools.jackson.databind.SerializationFeature.FAIL_ON_EMPTY_BEANS).build();
        assertThat(mapper.writeValueAsString(settings)).doesNotContain("SETTINGS_CANARY");
        assertThat(settings.toString()).doesNotContain("SETTINGS_CANARY");
    }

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
    void subjectCipherAndMigratorUseTheDataSource() {
        String master = MasterKey.generateBase64();
        String json = Keysets.toEncryptedJson(Keysets.generate(Purpose.AEAD), MasterKey.fromBase64(master), Purpose.AEAD);
        org.h2.jdbcx.JdbcDataSource ds = new org.h2.jdbcx.JdbcDataSource();
        ds.setURL("jdbc:h2:mem:starter-subjects;DB_CLOSE_DELAY=-1");

        runner.withBean(javax.sql.DataSource.class, () -> ds)
                .withPropertyValues("cripta.master-key=" + master, "cripta.keysets.aead=" + json)
                .run(ctx -> assertThat(ctx).hasSingleBean(io.github.remixpc.cripta.ColumnMigrator.class)
                        .doesNotHaveBean(io.github.remixpc.cripta.SubjectCipher.class));

        runner.withBean(javax.sql.DataSource.class, () -> ds)
                .withPropertyValues("cripta.master-key=" + master, "cripta.keysets.aead=" + json,
                        "cripta.subjects.enabled=true")
                .run(ctx -> {
                    var subjects = ctx.getBean(io.github.remixpc.cripta.SubjectCipher.class);
                    String v = subjects.encrypt("p1", "x", "c");
                    assertThat(subjects.decrypt("p1", v, "c")).isEqualTo("x");
                    assertThat(subjects.forget("p1")).isTrue();
                });
    }

    @Test
    void unknownKmsUriFailsAtStartupWithAHint() {
        runner.withPropertyValues("cripta.kms-uri=gcp-kms://projects/p/locations/l/keyRings/r/cryptoKeys/k")
                .run(ctx -> assertThat(ctx).hasFailed().getFailure().rootCause().hasMessageContaining("cripta-kms-gcp"));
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
    void optionalServicesFollowConfiguredKeysets() {
        String master = MasterKey.generateBase64();
        java.util.function.Function<Purpose, String> json = p -> Keysets.toEncryptedJson(Keysets.generate(p),
                MasterKey.fromBase64(master), p);

        runner.withPropertyValues("cripta.master-key=" + master, "cripta.keysets.aead=" + json.apply(Purpose.AEAD))
                .run(ctx -> {
                    assertThat(ctx).doesNotHaveBean(io.github.remixpc.cripta.DeterministicCipher.class)
                            .doesNotHaveBean(io.github.remixpc.cripta.BlindIndexer.class)
                            .doesNotHaveBean(io.github.remixpc.cripta.StreamCipher.class)
                            .hasSingleBean(io.github.remixpc.cripta.TokenService.class)
                            .hasSingleBean(io.github.remixpc.cripta.PasswordHasher.class);
                });

        runner.withPropertyValues("cripta.master-key=" + master,
                        "cripta.keysets.aead=" + json.apply(Purpose.AEAD),
                        "cripta.keysets.daead=" + json.apply(Purpose.DAEAD),
                        "cripta.keysets.mac=" + json.apply(Purpose.MAC),
                        "cripta.keysets.streaming=" + json.apply(Purpose.STREAMING),
                        "cripta.password.memory-kib=32768")
                .run(ctx -> {
                    assertThat(ctx).hasSingleBean(io.github.remixpc.cripta.DeterministicCipher.class)
                            .hasSingleBean(io.github.remixpc.cripta.BlindIndexer.class)
                            .hasSingleBean(io.github.remixpc.cripta.StreamCipher.class);
                    assertThat(ctx.getBean(io.github.remixpc.cripta.PasswordHasher.class).hash("x"))
                            .contains("m=32768");
                    assertThat(ctx.getBean("criptaHealthIndicator", HealthIndicator.class).health().getDetails())
                            .containsKeys("aeadKeys", "daeadKeys", "macKeys", "streamingKeys");
                });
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
