package io.github.remixpc.cripta.sample;

import io.github.remixpc.cripta.FieldCipher;
import io.github.remixpc.cripta.e2ee.DeviceDirectory;
import io.github.remixpc.cripta.e2ee.DeviceKeys;
import io.github.remixpc.cripta.e2ee.Recipient;
import io.github.remixpc.cripta.e2ee.Relay;
import io.github.remixpc.cripta.e2ee.ReplayStore;
import io.github.remixpc.cripta.e2ee.Sender;
import io.github.remixpc.cripta.Keysets;
import io.github.remixpc.cripta.MasterKey;
import io.github.remixpc.cripta.PasswordHasher;
import io.github.remixpc.cripta.Purpose;
import io.github.remixpc.cripta.StreamCipher;
import io.github.remixpc.cripta.TokenService;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.health.contributor.HealthIndicator;
import org.springframework.boot.health.contributor.Status;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.testcontainers.service.connection.ServiceConnection;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import org.testcontainers.postgresql.PostgreSQLContainer;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.time.Instant;
import java.time.LocalDate;
import java.util.concurrent.atomic.AtomicInteger;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

@SpringBootTest(properties = "cripta.security.strict-mode=false")
@Testcontainers
class ClienteEncryptionE2eTest {

    @Container
    @ServiceConnection
    static PostgreSQLContainer postgres = new PostgreSQLContainer("postgres:17-alpine");

    static final String MASTER = MasterKey.generateBase64();
    static final AtomicInteger SEQ = new AtomicInteger();
    static com.google.crypto.tink.KeysetHandle OLD_AEAD;

    @DynamicPropertySource
    static void keys(DynamicPropertyRegistry registry) {
        registry.add("cripta.master-key", () -> MASTER);
        registry.add("cripta.subjects.enabled", () -> "true");
        registry.add("cripta.rotation.pause", () -> "0ms");
        registry.add("cripta.audit.enabled", () -> "true");
        registry.add("management.endpoints.web.exposure.include", () -> "health,cripta");
        for (Purpose p : Purpose.values()) {
            // The app runs on a rotated AEAD keyset; OLD_AEAD holds only the previous key, to write "old" rows.
            var handle = Keysets.generate(p);
            if (p == Purpose.AEAD) {
                OLD_AEAD = handle;
                handle = Keysets.rotate(handle, p);
            }
            String json = Keysets.toEncryptedJson(handle, MasterKey.fromBase64(MASTER), p);
            registry.add(p.propertyName(), () -> json);
        }
    }

    static final java.util.List<io.github.remixpc.cripta.CriptaAudit.AccessEvent> AUDIT =
            new java.util.concurrent.CopyOnWriteArrayList<>();

    @org.springframework.boot.test.context.TestConfiguration
    static class AuditSink {
        @org.springframework.context.annotation.Bean
        io.github.remixpc.cripta.CriptaAudit.Sink criptaAuditSink() {
            return AUDIT::add;
        }
    }

    @Autowired ClienteRepository repository;
    @Autowired JdbcTemplate jdbc;
    @Autowired HealthIndicator criptaHealthIndicator;
    @Autowired FieldCipher cipher;
    @Autowired PasswordHasher passwords;
    @Autowired TokenService tokens;
    @Autowired StreamCipher streams;
    @Autowired io.github.remixpc.cripta.ColumnMigrator migrator;
    @Autowired io.github.remixpc.cripta.SubjectCipher subjects;

    private String raw(String column, Long id) {
        return jdbc.queryForObject("select " + column + " from cliente where id = ?", String.class, id);
    }

    private Cliente novo(String nome, String cpf) {
        Cliente c = new Cliente(nome, cpf, "(11) 98765-4321");
        c.setEmail(nome.toLowerCase() + SEQ.incrementAndGet() + "@Exemplo.com");
        c.setCartaoSus("898" + SEQ.incrementAndGet());
        return c;
    }

    @Test
    void databaseOnlySeesCiphertext() {
        Cliente cliente = novo("Maria", "123.456.789-09");
        cliente.setDocumento("RG 12.345.678-9".getBytes());
        cliente.setNascimento(LocalDate.of(1990, 5, 17));
        Long id = repository.save(cliente).getId();

        assertThat(raw("cpf", id)).startsWith("cripta1:").doesNotContain("123.456");
        assertThat(raw("telefone", id)).startsWith("cripta1:").doesNotContain("98765");
        assertThat(raw("nascimento", id)).startsWith("cripta1:").doesNotContain("1990");
        assertThat(raw("cartao_sus", id)).startsWith("cripta1d:");
        byte[] documento = jdbc.queryForObject("select documento from cliente where id = ?", byte[].class, id);
        assertThat(new String(documento)).doesNotContain("12.345");

        Cliente loaded = repository.findById(id).orElseThrow();
        assertThat(loaded.getCpf()).isEqualTo("123.456.789-09");
        assertThat(loaded.getNascimento()).isEqualTo(LocalDate.of(1990, 5, 17));
        assertThat(new String(loaded.getDocumento())).isEqualTo("RG 12.345.678-9");
        assertThat(loaded.toString()).contains("REDACTED").doesNotContain("123.456");
    }

    /** Regression: a shared type instance used to encrypt every column with the last column's context. */
    @Test
    void eachColumnHasItsOwnContext() {
        Long id = repository.save(novo("Ana", "123.456.789-09")).getId();

        assertThat(cipher.decrypt(raw("cpf", id), "Cliente.cpf")).isEqualTo("123.456.789-09");
        assertThat(cipher.decrypt(raw("telefone", id), "Cliente.telefone")).isEqualTo("(11) 98765-4321");
    }

    @Test
    void updatingNameKeepsEncryptedColumnsUntouched() {
        Long id = repository.save(novo("João", "111.222.333-44")).getId();
        String before = raw("cpf", id);

        Cliente cliente = repository.findById(id).orElseThrow();
        cliente.setNome("João Silva");
        repository.save(cliente);

        assertThat(raw("cpf", id)).isEqualTo(before);
    }

    @Test
    void findsByEmailCaseInsensitivelyThroughBlindIndex() {
        Cliente c = novo("Bia", "1");
        c.setEmail("Bia.Souza@Exemplo.com");
        Long id = repository.save(c).getId();

        assertThat(raw("email", id)).startsWith("cripta1:");
        assertThat(repository.findByEmail("  bia.souza@exemplo.COM")).map(Cliente::getId).contains(id);
        assertThat(repository.findByEmail("outra@exemplo.com")).isEmpty();
    }

    @Test
    void findsAndEnforcesUniquenessOnDeterministicColumn() {
        Cliente c = novo("Caio", "2");
        c.setCartaoSus("898001234567890");
        Long id = repository.save(c).getId();

        assertThat(repository.findByCartaoSus("898001234567890")).map(Cliente::getId).contains(id);

        Cliente dup = novo("Duda", "3");
        dup.setCartaoSus("898001234567890");
        assertThatThrownBy(() -> repository.saveAndFlush(dup)).isInstanceOf(DataIntegrityViolationException.class);
    }

    @Test
    void passwordsTokensAndFilesWork() throws Exception {
        String hash = passwords.hash("senha forte 123");
        assertThat(hash).startsWith("$argon2id$");
        assertThat(passwords.verify("senha forte 123", hash)).isTrue();

        String link = tokens.sign("cliente:7", Instant.now().plusSeconds(600), "reset-password");
        assertThat(tokens.verify(link, "reset-password")).isEqualTo("cliente:7");

        ByteArrayOutputStream enc = new ByteArrayOutputStream();
        try (OutputStream out = streams.encrypting(enc, "laudos/7")) {
            out.write("laudo confidencial".getBytes());
        }
        try (InputStream in = streams.decrypting(new ByteArrayInputStream(enc.toByteArray()), "laudos/7")) {
            assertThat(new String(in.readAllBytes())).isEqualTo("laudo confidencial");
        }
    }

    /** Adopting cripta on a table that already has plaintext data. */
    @Test
    void migratorEncryptsExistingPlaintextRows() throws Exception {
        Long id = repository.save(novo("Eva", "999")).getId();
        jdbc.update("update cliente set cpf = ? where id = ?", "555.666.777-88", id);

        var result = migrator.reencrypt(new io.github.remixpc.cripta.ColumnMigrator.ReencryptSpec("cliente", "id",
                "cpf", "Cliente.cpf", io.github.remixpc.cripta.ColumnMigrator.Mode.RANDOMIZED, false, true));

        assertThat(result.updated()).isEqualTo(1);
        assertThat(raw("cpf", id)).startsWith("cripta1:");
        assertThat(repository.findById(id).orElseThrow().getCpf()).isEqualTo("555.666.777-88");
    }

    @Test
    void forgettingAPersonMakesTheirDataUnreadable() {
        String laudo = subjects.encrypt("cliente-42", "diagnóstico sigiloso", "Laudo.texto");
        assertThat(jdbc.queryForObject("select count(*) from cripta_subject_key", Integer.class)).isPositive();

        subjects.forget("cliente-42");

        assertThatThrownBy(() -> subjects.decrypt("cliente-42", laudo, "Laudo.texto"))
                .isInstanceOf(io.github.remixpc.cripta.SubjectCipher.SubjectForgottenException.class);
    }

    @Autowired LaudoRepository laudos;

    @Test
    void rowTagDetectsResultsSwappedBetweenReports() {
        Long positivo = laudos.save(new Laudo(1L, "positivo")).getId();
        Long negativo = laudos.save(new Laudo(2L, "negativo")).getId();

        jdbc.update("update laudo set resultado = (select resultado from laudo where id = ?) where id = ?", positivo, negativo);

        assertThatThrownBy(() -> laudos.findById(negativo))
                .isInstanceOf(io.github.remixpc.cripta.hibernate.RowTamperedException.class);
        assertThat(laudos.findById(positivo)).map(Laudo::getResultado).contains("positivo");
    }

    @Test
    void rowTagFollowsLegitimateUpdates() {
        Laudo laudo = laudos.save(new Laudo(3L, "pendente"));
        laudo.setResultado("negativo");
        laudos.save(laudo);

        assertThat(laudos.findById(laudo.getId())).map(Laudo::getResultado).contains("negativo");
    }

    @Autowired tools.jackson.databind.json.JsonMapper json;

    @Test
    void derivedQueriesOnEncryptedEmailUseTheBlindIndex() {
        Cliente a = novo("Zeca", "1");
        a.setEmail("Zeca.Lima@Exemplo.com");
        Cliente b = novo("Yara", "2");
        b.setEmail("yara@exemplo.com");
        Long ida = repository.save(a).getId();
        Long idb = repository.save(b).getId();

        assertThat(repository.findByEmail(" ZECA.lima@exemplo.com")).map(Cliente::getId).contains(ida);
        assertThat(repository.findByEmail("ninguem@exemplo.com")).isEmpty();
        assertThat(repository.existsByEmail("YARA@exemplo.com")).isTrue();
        assertThat(repository.countByEmailAndNome("yara@exemplo.com", "Yara")).isEqualTo(1);
        assertThat(repository.countByEmailAndNome("yara@exemplo.com", "Outra")).isZero();
        assertThat(repository.findByEmailIn(java.util.List.of("yara@exemplo.com", "zeca.lima@exemplo.com"),
                org.springframework.data.domain.Sort.by("nome"))).extracting(Cliente::getId).containsExactly(idb, ida);
        assertThat(repository.findByEmailOrNomeOrderByNomeAsc("zeca.lima@exemplo.com", "Yara"))
                .extracting(Cliente::getId).containsExactly(idb, ida);
    }

    @Test
    void relayStoresOpaqueBytesInPostgresAndRecipientClaimsOnce() throws Exception {
        var source = java.util.UUID.randomUUID();
        var target = java.util.UUID.randomUUID();
        var clock = java.time.Clock.systemUTC();
        var signing = DeviceKeys.SIGNING.generate();
        var privateKey = DeviceKeys.DECRYPTION.generate();
        var db = jdbc.getDataSource();
        jdbc.execute("create table cripta_revoked(device_id varchar(36) primary key)");
        jdbc.execute("create table cripta_replay(sender varchar(36),recipient varchar(36),"
                + "message_id varchar(36),expires bigint,primary key(sender,recipient,message_id))");
        jdbc.execute("create table encrypted_inbox(body bytea not null)");
        var devices = new DeviceDirectory(db);
        devices.enroll(source, signing.getPublicKeysetHandle());
        devices.enroll(target, privateKey.getPublicKeysetHandle());
        java.util.function.BiPredicate<java.util.UUID, java.util.UUID> route =
                (a, b) -> source.equals(a) && target.equals(b);
        var sender = new Sender(source, signing, devices, clock);
        var relay = new Relay(devices, clock, route);
        var receiver = new Recipient(target, privateKey, devices, clock, route, ReplayStore.jdbc(db));
        String canary = "UNANNOTATED_FUTURE_FIELD_812453";
        var plain = json.writeValueAsBytes(java.util.Map.of("futureField", canary));
        var message = sender.seal(plain, target, java.time.Duration.ofMinutes(2));
        relay.verify(message.bytes()).forward(body -> jdbc.update("insert into encrypted_inbox values (?)", body));
        var stored = jdbc.queryForObject("select body from encrypted_inbox", byte[].class);
        assertThat(stored).isEqualTo(message.bytes());
        assertThat(new String(stored, java.nio.charset.StandardCharsets.UTF_8)).doesNotContain(canary);
        try (var opened = receiver.open(stored)) {
            assertThat(opened.reveal()).isEqualTo(plain);
        }
        assertThatThrownBy(() -> receiver.open(stored)).isInstanceOf(java.security.GeneralSecurityException.class);
    }

    @Test
    void jsonMessagesCarrySensitiveFieldsEncrypted() {
        ClienteMessage msg = new ClienteMessage(1L, "Maria", "123.456.789-09", LocalDate.of(1990, 5, 17));

        assertThat(msg.toString()).isEqualTo("ClienteMessage[REDACTED]");
        String body = json.writeValueAsString(msg);

        assertThat(body).doesNotContain("Maria", "123.456", "1990");
        var read = json.readValue(body, ClienteMessage.class);
        assertThat(read.id()).isEqualTo(msg.id());
        assertThat(read.nome()).isEqualTo(msg.nome());
        assertThat(read.cpf()).isEqualTo(msg.cpf());
        assertThat(read.nascimento()).isEqualTo(msg.nascimento());
    }

    @Autowired io.github.remixpc.cripta.spring.rotation.CriptaEndpoint criptaEndpoint;
    @Autowired io.micrometer.core.instrument.MeterRegistry meters;

    @SuppressWarnings("unchecked")
    private java.util.Map<String, Object> columnStatus(String column) {
        var columns = (java.util.List<java.util.Map<String, Object>>) criptaEndpoint.status().get("columns");
        return columns.stream().filter(c -> "cliente".equals(c.get("table")) && column.equals(c.get("column")))
                .findFirst().orElseThrow();
    }

    @Test
    void rotationEndpointFindsOldKeysAndBackgroundJobFixesThem() throws Exception {
        Long id = repository.save(novo("Olga", "777")).getId();
        FieldCipher oldCipher = new FieldCipher(io.github.remixpc.cripta.StaticKeyProvider.builder()
                .keyset(Purpose.AEAD, OLD_AEAD).build());
        jdbc.update("update cliente set cpf = ? where id = ?", oldCipher.encrypt("777.000.000-77", "Cliente.cpf"), id);
        // The registry knows the physical (snake_case) names.
        assertThat(rotationService.columns()).anyMatch(c -> c.column().equals("cartao_sus"));

        invalidateStatus();
        assertThat(((Number) columnStatus("cpf").get("onOlderKeys")).longValue()).isPositive();

        assertThat(criptaEndpoint.reencrypt(null).get("started")).isEqualTo(true);
        long deadline = System.currentTimeMillis() + 30_000;
        while (!java.util.Set.of("done", "failed").contains(rotationService.job().state())) {
            assertThat(System.currentTimeMillis()).isLessThan(deadline);
            Thread.sleep(50);
        }

        assertThat(rotationService.job().state()).isEqualTo("done");
        assertThat(columnStatus("cpf").get("onOlderKeys")).isEqualTo(0L);
        assertThat(repository.findById(id).orElseThrow().getCpf()).isEqualTo("777.000.000-77");
        assertThat(cipher.usesPrimaryKey(raw("cpf", id))).isTrue();
        assertThat(criptaEndpoint.status().toString()).doesNotContain("777.000");
    }

    @Autowired io.github.remixpc.cripta.spring.rotation.RotationService rotationService;

    @Autowired io.github.remixpc.cripta.BlindIndexer indexer;

    /** After a MAC rotation every index is stale: POST {"job":"reindex"} recomputes them from the encrypted sources. */
    @Test
    void reindexJobRecomputesBlindAndSearchIndexes() throws Exception {
        Cliente c = novo("Rita", "888");
        c.setEndereco("Rua das Flores 10, Recife");
        Long id = repository.save(c).getId();
        String email = c.getEmail();
        String bidx = raw("email_bidx", id);
        String search = raw("endereco_search", id);
        jdbc.update("update cliente set email_bidx = 'stale', endereco_search = ' stale ' where id = ?", id);
        assertThat(repository.findByEmail(email)).isEmpty();

        assertThat(rotationService.indexes()).anySatisfy(i -> assertThat(i.indexColumn()).isEqualTo("email_bidx"))
                .anySatisfy(i -> assertThat(i.indexColumn()).isEqualTo("endereco_search"));
        assertThat(criptaEndpoint.reencrypt("reindex").get("started")).isEqualTo(true);
        long deadline = System.currentTimeMillis() + 30_000;
        while (!java.util.Set.of("done", "failed").contains(rotationService.job().state())) {
            assertThat(System.currentTimeMillis()).isLessThan(deadline);
            Thread.sleep(50);
        }

        assertThat(rotationService.job().state()).isEqualTo("done");
        assertThat(raw("email_bidx", id)).isEqualTo(bidx);
        assertThat(raw("endereco_search", id)).isEqualTo(search);
        assertThat(repository.findByEmail(email)).isPresent();
        assertThat(criptaEndpoint.status().toString()).contains("endereco_search").doesNotContain("Flores");
    }

    private void invalidateStatus() {
        rotationService.refreshStatus();
    }

    @Test
    void metricsCountOperationsAndFailures() {
        String ct = cipher.encrypt("x", "Metricas.c");
        assertThatThrownBy(() -> cipher.decrypt(ct, "Metricas.outro"));

        assertThat(meters.get("cripta.operations").tag("primitive", "field").tag("operation", "encrypt")
                .tag("outcome", "success").counter().count()).isPositive();
        assertThat(meters.get("cripta.operations").tag("primitive", "field").tag("operation", "decrypt")
                .tag("outcome", "failure").counter().count()).isPositive();
    }

    @Test
    void springDataSearchesEncryptedAddressesByWordPrefix() {
        Cliente a = novo("Beatriz", "1");
        a.setEndereco("Rua das Gardênias 45, Olinda - PE");
        Cliente b = novo("Bruno", "2");
        b.setEndereco("Avenida Gardenal 10, Recife - PE");
        Cliente c = novo("Bianca", "3");
        c.setEndereco("Travessa Olindina 7, Natal - RN");
        repository.saveAll(java.util.List.of(a, b, c));

        assertThat(raw("endereco", a.getId())).startsWith("cripta1:").doesNotContain("Gard");
        assertThat(raw("endereco_search", a.getId())).doesNotContain("gard", "olinda");
        assertThat(repository.findByEnderecoContaining("gardenia")).extracting(Cliente::getNome)
                .containsExactly("Beatriz"); // "gardenal" shares the 8-letter prefix: filtered out
        assertThat(repository.findByEnderecoContaining("GARD olin")).extracting(Cliente::getNome)
                .containsExactly("Beatriz");
        assertThat(repository.countByEnderecoContaining("olind")).isEqualTo(2);
        assertThat(repository.findByEnderecoContainingAndNome("gard", "Bruno")).extracting(Cliente::getNome)
                .containsExactly("Bruno");
        assertThatThrownBy(() -> repository.findByEnderecoContaining("ga")).hasMessageContaining("at least 3");
    }

    @Test
    void auditEventsNameTheEncryptedFieldsButNeverTheValues() {
        Long id = repository.save(novo("Auditada", "999.888.777-66")).getId();
        AUDIT.clear();

        repository.findById(id);

        assertThat(AUDIT).anySatisfy(e -> {
            assertThat(e.action()).isEqualTo(io.github.remixpc.cripta.CriptaAudit.Action.READ);
            assertThat(e.entity()).isEqualTo("Cliente");
            assertThat(e.id()).isEqualTo(String.valueOf(id));
            assertThat(e.fields()).contains("cpf", "email", "endereco");
        });
        assertThat(AUDIT.toString()).doesNotContain("999.888");
    }

    @Test
    void healthIsUpAndListsAllKeysets() {
        var health = criptaHealthIndicator.health();
        assertThat(health.getStatus()).isEqualTo(Status.UP);
        assertThat(health.getDetails()).containsKeys("aeadKeys", "daeadKeys", "macKeys", "streamingKeys");
    }
}
