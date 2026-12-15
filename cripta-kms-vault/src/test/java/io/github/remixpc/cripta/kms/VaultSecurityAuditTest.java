package io.github.remixpc.cripta.kms;

import com.google.crypto.tink.Aead;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Security audit, December 2026 (see docs/security-audit-2026-12.md), finding A11: the Vault provider accepts a
 * plain-http VAULT_ADDR (the token travels in clear) and URI segments such as "..", which leave the /v1/ prefix.
 * No Docker needed: a local HTTP server records what the provider sends.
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
    }

    @AfterEach
    void stop() {
        server.stop(0);
        System.clearProperty("VAULT_ADDR");
        System.clearProperty("VAULT_TOKEN");
    }

    @Test
    void a11_plainHttpAddressIsAcceptedAndTheTokenIsSentInClear() throws Exception {
        Aead aead = new VaultKmsProvider().aead("vault-transit://cripta");

        aead.encrypt(new byte[]{1}, new byte[0]);

        assertThat(tokens).containsExactly("s.audit-token");
        assertThat(paths).containsExactly("/v1/transit/encrypt/cripta");
    }

    @Test
    void a11_dotSegmentsInTheUriLeaveTheV1Prefix() throws Exception {
        Aead aead = new VaultKmsProvider().aead("vault-transit://../cripta");

        aead.encrypt(new byte[]{1}, new byte[0]);

        assertThat(paths).containsExactly("/encrypt/cripta");
    }
}
