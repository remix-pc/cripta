package io.github.remixpc.cripta.kms;

import com.azure.security.keyvault.keys.KeyClient;
import com.azure.security.keyvault.keys.models.CreateRsaKeyOptions;
import com.azure.security.keyvault.keys.models.KeyOperation;
import com.github.nagyesta.lowkeyvault.testcontainers.LowkeyVaultContainer;
import com.google.crypto.tink.Aead;
import io.github.remixpc.cripta.KmsProvider;
import io.github.remixpc.cripta.Keysets;
import io.github.remixpc.cripta.Purpose;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;

import java.security.GeneralSecurityException;
import java.util.ServiceLoader;

import static com.github.nagyesta.lowkeyvault.testcontainers.LowkeyVaultContainerBuilder.lowkeyVault;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/** Runs against Lowkey Vault, a Key Vault emulator; DefaultAzureCredential itself is not exercised here. */
@Testcontainers
class AzureKeyVaultProviderTest {
    @Container
    static LowkeyVaultContainer vault = lowkeyVault("nagyesta/lowkey-vault:7.4.38").build();

    static Aead master;

    @BeforeAll
    static void createKey() {
        KeyClient keys = vault.getClientFactory().getKeyClientBuilderForDefaultVault().buildClient();
        String keyId = keys.createRsaKey(new CreateRsaKeyOptions("cripta-master").setKeySize(3072)
                .setKeyOperations(KeyOperation.WRAP_KEY, KeyOperation.UNWRAP_KEY, KeyOperation.ENCRYPT, KeyOperation.DECRYPT)).getId();
        master = AzureKeyVaultProvider.envelope(vault.getClientFactory().getCryptoClientBuilderForDefaultVault()
                .keyIdentifier(keyId).buildClient());
    }

    @Test
    void encryptsKeysetsWithAKeyThatStaysInKeyVault() {
        String json = Keysets.toEncryptedJson(Keysets.generate(Purpose.AEAD), master, Purpose.AEAD);

        assertThat(Keysets.fromJson(json, Purpose.AEAD, master, false).getPrimary()).isNotNull();
    }

    @Test
    void associatedDataAndIntegrityAreChecked() throws GeneralSecurityException {
        byte[] ct = master.encrypt("x".getBytes(), "a".getBytes());

        assertThat(master.decrypt(ct, "a".getBytes())).isEqualTo("x".getBytes());
        assertThatThrownBy(() -> master.decrypt(ct, "b".getBytes())).isInstanceOf(GeneralSecurityException.class);
        ct[ct.length - 1] ^= 1;
        assertThatThrownBy(() -> master.decrypt(ct, "a".getBytes())).isInstanceOf(GeneralSecurityException.class);
        assertThatThrownBy(() -> master.decrypt(new byte[]{1, 0}, "a".getBytes())).isInstanceOf(GeneralSecurityException.class);
    }

    @Test
    void isDiscoveredAndValidatesUris() {
        assertThat(ServiceLoader.load(KmsProvider.class)).anyMatch(p -> p.supports("azure-kv://v.vault.azure.net/keys/k"));
        assertThatThrownBy(() -> new AzureKeyVaultProvider().aead("azure-kv://v.vault.azure.net/secrets/k"))
                .hasMessageContaining("Invalid");
    }
}
