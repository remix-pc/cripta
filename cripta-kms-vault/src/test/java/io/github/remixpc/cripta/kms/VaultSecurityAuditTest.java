package io.github.remixpc.cripta.kms;

import com.google.crypto.tink.Aead;
import com.sun.net.httpserver.HttpServer;
import io.github.remixpc.cripta.CriptaException;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * Security audit, December 2026 (see docs/security-audit-2026-12.md), finding A11 (fixed): the Vault provider sent
 * its token over plain http to any host and accepted "." and ".." in the URI. Now plain http is only accepted for a
 * loopback address, dot segments are rejected, and only well-formed
 * Transit ciphertexts are sent. No Docker needed: a local HTTP server records what the provider sends.
 */
class VaultSecurityAuditTest {
    HttpServer server;
    final List<String> paths = new CopyOnWriteArrayList<>();
    final List<String> tokens = new CopyOnWriteArrayList<>();

    @BeforeEach
    void start() throws Exception {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", exchange -> {
            paths.add(exchange.getRequestURI().getPath());
            tokens.add(exchange.getRequestHeaders().getFirst("X-Vault-Token"));
            byte[] body = "{\"data\":{\"ciphertext\":\"vault:v1:abc\"}}".getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(200, body.length);
            exchange.getResponseBody().write(body);
            exchange.close();
        });
        server.start();
        System.setProperty("VAULT_ADDR", "http://127.0.0.1:" + server.getAddress().getPort());
        System.setProperty("VAULT_TOKEN", "s.audit-token");
        // Wins over the environment and over other tests; the opt-in test sets it to true itself.
        System.setProperty("CRIPTA_VAULT_ALLOW_HTTP", "false");
    }

    @AfterEach
    void stop() {
        server.stop(0);
        System.clearProperty("VAULT_ADDR");
        System.clearProperty("VAULT_TOKEN");
        System.clearProperty("CRIPTA_VAULT_ALLOW_HTTP");
    }

    @Test
    void a11_plainHttpIsStillAcceptedOnLoopback() throws Exception {
        Aead aead = new VaultKmsProvider().aead("vault-transit://cripta");

        aead.encrypt(new byte[]{1}, new byte[0]);

        assertThat(tokens).containsExactly("s.audit-token");
        assertThat(paths).containsExactly("/v1/transit/encrypt/cripta");
    }

    @Test
    void a11_plainHttpToAnotherHostIsRejected() {
        System.setProperty("VAULT_ADDR", "http://vault.example.com:8200");

        assertThatThrownBy(() -> new VaultKmsProvider().aead("vault-transit://cripta"))
                .isInstanceOf(CriptaException.class).hasMessageContaining("https")
                .hasMessageNotContaining("s.audit-token");
    }

    @Test
    void a11_legacyOverrideCannotExposeToken() {
        System.setProperty("VAULT_ADDR", "http://vault.example.com:8200");
        System.setProperty("CRIPTA_VAULT_ALLOW_HTTP", "true");

        assertThatThrownBy(() -> new VaultKmsProvider().aead("vault-transit://cripta"))
                .isInstanceOf(CriptaException.class).hasMessageContaining("https");
    }

    @Test
    void a11_httpsIsAccepted() {
        System.setProperty("VAULT_ADDR", "https://vault.example.com:8200");

        assertThatCode(() -> new VaultKmsProvider().aead("vault-transit://cripta")).doesNotThrowAnyException();
    }

    @Test
    void a11_dotSegmentsAreRejected() {
        for (String uri : List.of("vault-transit://../cripta", "vault-transit://transit/..", "vault-transit://./k")) {
            assertThatThrownBy(() -> new VaultKmsProvider().aead(uri)).isInstanceOf(CriptaException.class);
        }
        assertThat(paths).isEmpty();
    }

    @Test
    void a11_malformedCiphertextIsNotSentToVault() {
        Aead aead = new VaultKmsProvider().aead("vault-transit://cripta");
        byte[] injected = "vault:v1:abc\",\"plaintext\":\"x".getBytes(StandardCharsets.UTF_8);

        assertThatThrownBy(() -> aead.decrypt(injected, new byte[0])).isInstanceOf(GeneralSecurityException.class);
        assertThat(paths).isEmpty();
    }
}
