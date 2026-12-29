package io.github.remixpc.cripta;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.Reader;
import java.io.Writer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.DriverManager;
import java.time.Instant;
import java.util.Base64;
import java.util.List;
import java.util.Properties;
import java.util.concurrent.atomic.AtomicInteger;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Frozen values written by cripta 0.9 with fixed keys. Every later version must still read them and compute the same
 * indexes: if this test fails, stored data would become unreadable or unsearchable after an upgrade. Never edit the
 * vectors file to make the test pass; add a new format instead.
 *
 * <p>Regenerate only when adding vectors: {@code ./mvnw -pl cripta-migration test -Dtest=CompatibilityVectorsTest
 * -Dcripta.writeVectors=src/test/resources/compat/v0.9.properties}.
 */
class CompatibilityVectorsTest {
    static final AtomicInteger DB = new AtomicInteger();
    static Properties v = new Properties();
    static StaticKeyProvider keys;

    @BeforeAll
    static void load() throws Exception {
        String out = System.getProperty("cripta.writeVectors");
        if (out != null) {
            write(Path.of(out));
        }
        try (InputStream in = CompatibilityVectorsTest.class.getResourceAsStream("/compat/v0.9.properties")) {
            v.load(new java.io.InputStreamReader(in, StandardCharsets.UTF_8));
        }
        StaticKeyProvider.Builder b = StaticKeyProvider.builder();
        for (Purpose p : Purpose.values()) {
            b.keyset(p, Keysets.fromJson(v.getProperty("keyset." + p.name()), p, null, true));
        }
        keys = b.build();
    }

    private static JdbcSubjectKeyStore store(String table) {
        String url = "jdbc:h2:mem:compat" + DB.incrementAndGet() + ";DB_CLOSE_DELAY=-1";
        var s = new JdbcSubjectKeyStore(() -> DriverManager.getConnection(url), table);
        s.createTableIfMissing();
        return s;
    }

    private static void write(Path file) throws Exception {
        StaticKeyProvider k = TestKeys.all();
        Properties p = new Properties();
        for (Purpose purpose : Purpose.values()) {
            p.setProperty("keyset." + purpose.name(), Keysets.toCleartextJson(k.keyset(purpose)));
        }
        p.setProperty("field.text", new FieldCipher(k).encrypt("Maria José", "Cliente.nome"));
        p.setProperty("field.bytes", Base64.getEncoder().encodeToString(
                new FieldCipher(k).encryptBytes(new byte[]{1, 2, 3}, "Cliente.doc")));
        p.setProperty("det.text", new DeterministicCipher(k).encrypt("SUS-123", "Cliente.cartaoSus"));
        p.setProperty("bidx", new BlindIndexer(k).index("Cliente.email", "Maria@X.com", Normalize.LOWER_TRIM));
        p.setProperty("search", new BlindIndexer(k).searchTokens("Cliente.nome", "Maria José", SearchKind.WORD_PREFIXES,
                Normalize.FOLD, 3, 8, 8));
        var tenantStore = store("cripta_tenant_key");
        p.setProperty("tenant.text", new TenantCipher(k, tenantStore).encrypt("acme", "segredo", "Fatura.obs"));
        p.setProperty("tenant.keyset", tenantStore.load("acme").orElseThrow());
        var subjectStore = store("cripta_subject_key");
        p.setProperty("subject.text", new SubjectCipher(k, subjectStore).encrypt("ana", "diagnóstico", "Laudo.texto"));
        p.setProperty("subject.keyset", subjectStore.load("ana").orElseThrow());
        p.setProperty("token.signed", new TokenService(k).sign("pedido-42", Instant.parse("2100-01-01T00:00:00Z"), "link"));
        p.setProperty("token.hash", new TokenService(k).hash("tok_abc"));
        p.setProperty("rowtag", new RowTagger(k).tag("Cliente", 7L, List.of("a".getBytes(StandardCharsets.UTF_8))));
        p.setProperty("password", new PasswordHasher().hash("senha forte"));
        ByteArrayOutputStream stream = new ByteArrayOutputStream();
        try (OutputStream out = new StreamCipher(k).encrypting(stream, "Arquivo.pdf")) {
            out.write("conteúdo".getBytes(StandardCharsets.UTF_8));
        }
        p.setProperty("stream", Base64.getEncoder().encodeToString(stream.toByteArray()));
        try (Writer w = Files.newBufferedWriter(file, StandardCharsets.UTF_8)) {
            p.store(w, "cripta 0.9 compatibility vectors (test keys only, never use them for real data)");
        }
    }

    @Test
    void fieldAndDeterministicValuesStillDecrypt() {
        assertThat(new FieldCipher(keys).decrypt(v.getProperty("field.text"), "Cliente.nome")).isEqualTo("Maria José");
        assertThat(new FieldCipher(keys).decryptBytes(Base64.getDecoder().decode(v.getProperty("field.bytes")),
                "Cliente.doc")).containsExactly(1, 2, 3);
        assertThat(new DeterministicCipher(keys).decrypt(v.getProperty("det.text"), "Cliente.cartaoSus"))
                .isEqualTo("SUS-123");
        assertThat(new DeterministicCipher(keys).encrypt("SUS-123", "Cliente.cartaoSus"))
                .isEqualTo(v.getProperty("det.text"));
    }

    @Test
    void indexesAreComputedExactlyAsBefore() {
        assertThat(new BlindIndexer(keys).index("Cliente.email", "Maria@X.com", Normalize.LOWER_TRIM))
                .isEqualTo(v.getProperty("bidx"));
        assertThat(new BlindIndexer(keys).searchTokens("Cliente.nome", "Maria José", SearchKind.WORD_PREFIXES,
                Normalize.FOLD, 3, 8, 8)).isEqualTo(v.getProperty("search"));
        assertThat(new TokenService(keys).hash("tok_abc")).isEqualTo(v.getProperty("token.hash"));
        assertThat(new RowTagger(keys).verify(v.getProperty("rowtag"), "Cliente", 7L,
                List.of("a".getBytes(StandardCharsets.UTF_8)))).isTrue();
    }

    @Test
    void tenantAndSubjectKeysStillOpen() {
        var tenantStore = store("cripta_tenant_key");
        tenantStore.saveIfAbsent("acme", v.getProperty("tenant.keyset"));
        assertThat(new TenantCipher(keys, tenantStore).decrypt("acme", v.getProperty("tenant.text"), "Fatura.obs"))
                .isEqualTo("segredo");
        var subjectStore = store("cripta_subject_key");
        subjectStore.saveIfAbsent("ana", v.getProperty("subject.keyset"));
        assertThat(new SubjectCipher(keys, subjectStore).decrypt("ana", v.getProperty("subject.text"), "Laudo.texto"))
                .isEqualTo("diagnóstico");
    }

    @Test
    void tokensPasswordsAndStreamsStillVerify() throws Exception {
        assertThat(new TokenService(keys).verify(v.getProperty("token.signed"), "link")).isEqualTo("pedido-42");
        assertThat(new PasswordHasher().verify("senha forte", v.getProperty("password"))).isTrue();
        try (InputStream in = new StreamCipher(keys).decrypting(
                new ByteArrayInputStream(Base64.getDecoder().decode(v.getProperty("stream"))), "Arquivo.pdf")) {
            assertThat(new String(in.readAllBytes(), StandardCharsets.UTF_8)).isEqualTo("conteúdo");
        }
    }
}
