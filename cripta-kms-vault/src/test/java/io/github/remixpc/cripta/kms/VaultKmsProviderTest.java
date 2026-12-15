package io.github.remixpc.cripta.kms;

import io.github.remixpc.cripta.Keysets;
import io.github.remixpc.cripta.MasterKey;
import io.github.remixpc.cripta.Purpose;
import com.google.crypto.tink.Aead;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import org.testcontainers.vault.VaultContainer;

import java.security.GeneralSecurityException;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

@Testcontainers
class VaultKmsProviderTest {
    @Container
    static VaultContainer<?> vault = new VaultContainer<>("hashicorp/vault:1.21")
            .withVaultToken("root-token")
            .withInitCommand("secrets enable transit", "write -f transit/keys/cripta");

    @BeforeAll
    static void env() {
        System.setProperty("VAULT_ADDR", vault.getHttpHostAddress());
        System.setProperty("VAULT_TOKEN", "root-token");
        // The dev container only speaks http; its host is not loopback when Docker runs elsewhere.
        System.setProperty("CRIPTA_VAULT_ALLOW_HTTP", "true");
    }

    @Test
    void encryptsKeysetsWithAKeyThatStaysInVault() {
        Aead master = MasterKey.fromKms("vault-transit://cripta");
        String json = Keysets.toEncryptedJson(Keysets.generate(Purpose.AEAD), master, Purpose.AEAD);

        assertThat(Keysets.fromJson(json, Purpose.AEAD, master, false).getPrimary()).isNotNull();
        assertThatThrownBy(() -> Keysets.fromJson(json, Purpose.MAC, master, false)).isNotNull();
    }

    @Test
    void associatedDataIsChecked() throws GeneralSecurityException {
        Aead master = new VaultKmsProvider().aead("vault-transit://transit/cripta");
        byte[] ct = master.encrypt("x".getBytes(), "a".getBytes());

        assertThat(master.decrypt(ct, "a".getBytes())).isEqualTo("x".getBytes());
        assertThatThrownBy(() -> master.decrypt(ct, "b".getBytes())).isInstanceOf(GeneralSecurityException.class);
    }

    @Test
    void rejectsBadUris() {
        assertThatThrownBy(() -> new VaultKmsProvider().aead("vault-transit://a/b/c")).hasMessageContaining("Invalid");
        assertThatThrownBy(() -> new VaultKmsProvider().aead("vault-transit://k\"ey")).hasMessageContaining("Invalid");
    }
}
