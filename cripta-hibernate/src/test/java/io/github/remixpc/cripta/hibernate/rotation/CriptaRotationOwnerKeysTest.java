package io.github.remixpc.cripta.hibernate.rotation;

import io.github.remixpc.cripta.JdbcSubjectKeyStore;
import io.github.remixpc.cripta.Keysets;
import io.github.remixpc.cripta.Purpose;
import io.github.remixpc.cripta.StaticKeyProvider;
import io.github.remixpc.cripta.SubjectCipher;
import io.github.remixpc.cripta.TenantCipher;
import org.junit.jupiter.api.Test;

import java.sql.DriverManager;
import java.time.Clock;
import java.time.Duration;
import java.util.HashMap;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

class CriptaRotationOwnerKeysTest {

    private static JdbcSubjectKeyStore store(String table) {
        JdbcSubjectKeyStore store = new JdbcSubjectKeyStore(
                () -> DriverManager.getConnection("jdbc:h2:mem:owner-keys;DB_CLOSE_DELAY=-1"), table);
        store.createTableIfMissing();
        return store;
    }

    /** A2: an unreadable tenant key must not keep subject keys from being re-wrapped. */
    @Test
    void subjectKeysAreRewrappedEvenWhenTenantKeysFail() {
        StaticKeyProvider keys = StaticKeyProvider.builder()
                .keyset(Purpose.AEAD, Keysets.generate(Purpose.AEAD)).build();
        JdbcSubjectKeyStore tenantStore = store("t_keys");
        TenantCipher tenants = new TenantCipher(keys, tenantStore, Duration.ZERO, Clock.systemUTC());
        tenants.encrypt("acme", "x", "c");
        tenantStore.replace("acme", tenantStore.load("acme").orElseThrow(), "{\"corrupted\":true}");
        SubjectCipher subjects = new SubjectCipher(keys, store("s_keys"), Duration.ZERO, Clock.systemUTC());
        subjects.encrypt("ana", "x", "c");

        CriptaRotation rotation = new CriptaRotation(null, keys, CriptaRotation.Settings.DEFAULTS, Clock.systemUTC())
                .ownerKeys(tenants, subjects);
        Map<String, CriptaRotation.ColumnProgress> progress = new HashMap<>();

        assertThat(rotation.rewrapOwnerKeys(progress)).isFalse();
        assertThat(progress.get("tenant keys").state()).isEqualTo("failed");
        assertThat(progress.get("tenant keys").toString()).contains("Rotation operation failed")
                .doesNotContain("acme", "corrupted");
        assertThat(progress.get("subject keys").state()).isEqualTo("done");
    }
}
