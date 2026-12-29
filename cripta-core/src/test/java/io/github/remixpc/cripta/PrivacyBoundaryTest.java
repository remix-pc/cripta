package io.github.remixpc.cripta;

import org.junit.jupiter.api.Test;
import java.time.Instant;
import java.util.List;
import static org.assertj.core.api.Assertions.*;

class PrivacyBoundaryTest {
    private static final String SECRET = "BOUNDARY_PRIVATE_947";

    @Test
    void metadataAndInfrastructureFailuresDoNotEchoIdentifiers() {
        var cipher = new FieldCipher(TestKeys.all());
        assertThatThrownBy(() -> cipher.decrypt("invalid", SECRET)).hasMessageNotContaining(SECRET);
        assertThat(new TenantCipher.TenantKeyMissingException(SECRET)).hasMessageNotContaining(SECRET);
        var audit = new CriptaAudit.AccessEvent(Instant.EPOCH, CriptaAudit.Action.READ, "User",
                SECRET, List.of("email"), SECRET, SECRET);
        assertThat(audit.toString()).doesNotContain(SECRET);
        assertThat(new com.google.gson.Gson().toJson(audit)).doesNotContain(SECRET);
        assertThat(audit.principal()).isEqualTo(SECRET);
        assertThat(new CriptaException("Storage failed", new java.sql.SQLException(SECRET))).hasNoCause();
    }

    @Test
    void keygenNeverOutputsMasterKeyOrInvalidArguments() {
        var bytes = new java.io.ByteArrayOutputStream();
        var out = new java.io.PrintStream(bytes);
        assertThatThrownBy(() -> Keygen.generate(java.util.Map.of(), out)).isInstanceOf(CriptaException.class);
        var master = MasterKey.generateBase64();
        var env = java.util.Map.of("CRIPTA_MASTER_KEY", master);
        assertThatThrownBy(() -> Keygen.generate(env, out, SECRET)).hasMessageNotContaining(SECRET).hasNoCause();
        assertThat(bytes.size()).isZero();
        Keygen.generate(env, out, "AEAD");
        assertThat(bytes.toString()).contains("encryptedKeyset").doesNotContain(master, "CRIPTA_MASTER_KEY=");
    }

    @Test
    void kmsEndpointErrorsDoNotIncludeEmbeddedCredentials() {
        for (var value : List.of("http://kms.example", "https://user:BOUNDARY_PRIVATE_947@kms.example",
                "https://kms.example?token=BOUNDARY_PRIVATE_947", "https://kms.example#BOUNDARY_PRIVATE_947")) {
            assertThatThrownBy(() -> KmsProvider.requireSecureEndpoint(java.net.URI.create(value)))
                    .isInstanceOf(CriptaException.class).hasMessageNotContaining(SECRET);
        }
    }

    @Test
    void apiKeyIsNotAReflectivelySerializableRecord() {
        var key = new TokenService.ApiKey(SECRET, SECRET);
        assertThat(new com.google.gson.Gson().toJson(key)).isEqualTo("{}");
        assertThat(key.toString()).doesNotContain(SECRET);
        assertThat(key.token()).isEqualTo(SECRET);
    }
}
