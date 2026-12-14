package io.github.remixpc.cripta.kms;

import com.azure.identity.DefaultAzureCredentialBuilder;
import com.azure.security.keyvault.keys.cryptography.CryptographyClient;
import com.azure.security.keyvault.keys.cryptography.CryptographyClientBuilder;
import com.azure.security.keyvault.keys.cryptography.models.KeyWrapAlgorithm;
import com.google.crypto.tink.Aead;
import io.github.remixpc.cripta.CriptaException;
import io.github.remixpc.cripta.KmsProvider;

import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.nio.ByteBuffer;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Arrays;

/**
 * {@code azure-kv://<vault>.vault.azure.net/keys/<name>[/<version>]}, an RSA key in Azure Key Vault or Managed HSM.
 * Credentials come from {@code DefaultAzureCredential} (environment, managed identity, Azure CLI login...).
 *
 * <p>Key Vault has no symmetric encryption for standard vaults, so this is envelope encryption: each call makes a
 * fresh AES-256-GCM key, encrypts locally, and has Key Vault wrap that key with RSA-OAEP-256. The RSA private key
 * never leaves Key Vault. Format: {@code 0x01 | u16 wrapped length | wrapped key | 12-byte IV | ciphertext+tag}.
 */
public final class AzureKeyVaultProvider implements KmsProvider {
    public static final String PREFIX = "azure-kv://";
    private static final byte VERSION = 0x01;
    private static final SecureRandom RANDOM = new SecureRandom();

    @Override
    public boolean supports(String keyUri) {
        return keyUri != null && keyUri.startsWith(PREFIX);
    }

    @Override
    public Aead aead(String keyUri) {
        String rest = keyUri.substring(PREFIX.length());
        if (!rest.matches("[A-Za-z0-9.-]+(:\\d+)?/keys/[A-Za-z0-9-]+(/[A-Za-z0-9]+)?")) {
            throw new CriptaException("Invalid Azure Key Vault URI; expected azure-kv://<vault>.vault.azure.net/keys/<name>");
        }
        return envelope(new CryptographyClientBuilder()
                .keyIdentifier("https://" + rest)
                .credential(new DefaultAzureCredentialBuilder().build())
                .buildClient());
    }

    /** Envelope Aead over an already configured client (custom credentials, proxies, tests). */
    public static Aead envelope(CryptographyClient client) {
        return new EnvelopeAead(client);
    }

    private record EnvelopeAead(CryptographyClient client) implements Aead {
        @Override
        public byte[] encrypt(byte[] plaintext, byte[] associatedData) throws GeneralSecurityException {
            byte[] dek = new byte[32];
            byte[] iv = new byte[12];
            RANDOM.nextBytes(dek);
            RANDOM.nextBytes(iv);
            byte[] wrapped;
            try {
                wrapped = client.wrapKey(KeyWrapAlgorithm.RSA_OAEP_256, dek).getEncryptedKey();
            } catch (RuntimeException e) {
                throw new GeneralSecurityException("Azure Key Vault wrapKey failed", e);
            }
            byte[] ct = gcm(Cipher.ENCRYPT_MODE, dek, iv, associatedData, plaintext);
            Arrays.fill(dek, (byte) 0);
            return ByteBuffer.allocate(3 + wrapped.length + iv.length + ct.length)
                    .put(VERSION).putShort((short) wrapped.length).put(wrapped).put(iv).put(ct).array();
        }

        @Override
        public byte[] decrypt(byte[] ciphertext, byte[] associatedData) throws GeneralSecurityException {
            try {
                ByteBuffer in = ByteBuffer.wrap(ciphertext);
                if (in.get() != VERSION) {
                    throw new GeneralSecurityException("Unknown envelope version");
                }
                byte[] wrapped = new byte[Short.toUnsignedInt(in.getShort())];
                in.get(wrapped);
                byte[] iv = new byte[12];
                in.get(iv);
                byte[] ct = new byte[in.remaining()];
                in.get(ct);
                byte[] dek;
                try {
                    dek = client.unwrapKey(KeyWrapAlgorithm.RSA_OAEP_256, wrapped).getKey();
                } catch (RuntimeException e) {
                    throw new GeneralSecurityException("Azure Key Vault unwrapKey failed", e);
                }
                try {
                    return gcm(Cipher.DECRYPT_MODE, dek, iv, associatedData, ct);
                } finally {
                    Arrays.fill(dek, (byte) 0);
                }
            } catch (java.nio.BufferUnderflowException e) {
                throw new GeneralSecurityException("Truncated envelope");
            }
        }

        private static byte[] gcm(int mode, byte[] key, byte[] iv, byte[] aad, byte[] data)
                throws GeneralSecurityException {
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(mode, new SecretKeySpec(key, "AES"), new GCMParameterSpec(128, iv));
            if (aad != null) {
                cipher.updateAAD(aad);
            }
            return cipher.doFinal(data);
        }

        @Override
        public String toString() {
            return "AzureKeyVaultEnvelopeAead";
        }
    }
}
