package io.github.remixpc.cripta;

import com.google.crypto.tink.KeysetHandle;
import com.google.crypto.tink.aead.PredefinedAeadParameters;
import com.google.crypto.tink.mac.PredefinedMacParameters;
import org.junit.jupiter.api.Test;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * Security audit, December 2026 (see docs/security-audit-2026-12.md). "A*" tests document a finding: open ones
 * assert the current, unwanted behaviour (invert them when fixing); fixed ones (A1, A2, A7) assert the fix.
 * "R*" tests document a hypothesis that was checked and refuted.
 */
class SecurityAuditTest {

    // ---- A1 (fixed): usesPrimaryKey on a corrupted value returns false instead of throwing ----

    @Test
    void a1_usesPrimaryKeyOnMalformedBase64ReturnsFalse() {
        StaticKeyProvider keys = TestKeys.all();
        FieldCipher field = new FieldCipher(keys);
        DeterministicCipher det = new DeterministicCipher(keys);
        TenantCipher tenants = new TenantCipher(keys, new MapStore());
        tenants.encrypt("acme", "x", "c"); // the tenant must have a key

        assertThat(field.usesPrimaryKey("cripta1:!!!")).isFalse();
        assertThat(det.usesPrimaryKey("cripta1d:!!!")).isFalse();
        assertThat(tenants.usesPrimaryKey("acme", "cripta1t:!!!")).isFalse();
    }

    @Test
    void a1_statusCountsTheCorruptedRowWithoutExposingItsId() throws Exception {
        String url = "jdbc:h2:mem:audit-a1;DB_CLOSE_DELAY=-1";
        try (var c = java.sql.DriverManager.getConnection(url); var s = c.createStatement()) {
            s.execute("create table cliente (id bigint primary key, cpf varchar(500))");
            s.execute("insert into cliente values (1, 'cripta1:!!!')");
        }
        ColumnMigrator migrator = new ColumnMigrator(() -> java.sql.DriverManager.getConnection(url),
                new FieldCipher(TestKeys.all()), null, null, 10);
        var spec = new ColumnMigrator.ReencryptSpec("cliente", "id", "cpf", "Cliente.cpf",
                ColumnMigrator.Mode.RANDOMIZED, false, false);

        assertThat(migrator.status(spec).onOlderKeys()).isEqualTo(1);
        assertThatThrownBy(() -> migrator.reencrypt(spec)).isInstanceOf(CriptaException.class)
                .hasMessageContaining("cliente.cpf").hasMessageNotContaining("id=1").hasNoCause();
    }

    // ---- A2 (fixed): one malformed row in the key table no longer breaks status or re-wrap for the others ----

    @Test
    void a2_malformedKeyRowIsCountedAndTheOthersAreRewrapped() {
        StaticKeyProvider before = TestKeys.all();
        MapStore store = new MapStore();
        new TenantCipher(before, store).encrypt("acme", "x", "c");
        store.keys.put("broken", "{\"encryptedKeyset\":\"!!!not-base64\"}");
        StaticKeyProvider after = StaticKeyProvider.builder()
                .keyset(Purpose.AEAD, Keysets.rotate(before.keyset(Purpose.AEAD), Purpose.AEAD)).build();
        TenantCipher tenants = new TenantCipher(after, store);

        assertThat(tenants.keyWrapStatus()).isEqualTo(new KeyWrapStatus(2, 0, 2));
        assertThatThrownBy(tenants::rewrapKeys).isInstanceOf(CriptaException.class).hasMessageContaining("1 key");
        assertThat(tenants.keyWrapStatus()).isEqualTo(new KeyWrapStatus(2, 1, 1)); // acme was re-wrapped
    }

    // ---- A3 (fixed): a TenantKeyPolicy decides which tenants may get a new key ----

    @Test
    void a3_withoutAPolicyAnyTenantIdStillCreatesAKey() {
        MapStore store = new MapStore();
        TenantCipher tenants = new TenantCipher(TestKeys.all(), store);

        for (int i = 0; i < 20; i++) {
            tenants.encrypt("attacker-chosen-" + i, "x", "c");
        }

        assertThat(store.keys).hasSize(20); // default stays TenantKeyPolicy.ALLOW_ALL, as before
    }

    @Test
    void a3_policyRefusesKeysForUnknownTenants() {
        MapStore store = new MapStore();
        TenantCipher tenants = new TenantCipher(TestKeys.all(), store, Duration.ofSeconds(60), Clock.systemUTC(),
                tenant -> tenant.equals("acme"));
        String v = tenants.encrypt("acme", "x", "c");

        assertThatThrownBy(() -> tenants.encrypt("attacker-chosen", "x", "c"))
                .isInstanceOf(TenantCipher.TenantNotAllowedException.class)
                .hasMessageNotContaining("attacker-chosen");
        assertThat(store.keys).containsOnlyKeys("acme");
        assertThat(tenants.decrypt("acme", v, "c")).isEqualTo("x");
    }

    @Test
    void a3_policyOnlyGatesNewKeys() {
        MapStore store = new MapStore();
        StaticKeyProvider keys = TestKeys.all();
        String v = new TenantCipher(keys, store).encrypt("legacy", "x", "c");
        TenantCipher strict = new TenantCipher(keys, store, Duration.ofSeconds(60), Clock.systemUTC(), t -> false);

        assertThat(strict.decrypt("legacy", v, "c")).isEqualTo("x");
        assertThat(strict.decrypt("legacy", strict.encrypt("legacy", "y", "c"), "c")).isEqualTo("y");
    }

    // ---- A4 (fixed): FieldCipher refuses contexts shaped like cripta's internal associated data ----

    @Test
    void a4_fieldContextCanNoLongerCollideWithTenantKeysetWrapping() throws Exception {
        StaticKeyProvider keys = TestKeys.all();
        MapStore store = new MapStore();
        new TenantCipher(keys, store).encrypt("acme", "x", "c");

        Matcher m = Pattern.compile("\"encryptedKeyset\"\\s*:\\s*\"([^\"]+)\"").matcher(store.keys.get("acme"));
        assertThat(m.find()).isTrue();
        byte[] wrapped = Base64.getDecoder().decode(m.group(1));
        String asField = FieldCipher.TEXT_PREFIX + Base64.getUrlEncoder().withoutPadding().encodeToString(wrapped);
        FieldCipher field = new FieldCipher(keys);

        // FieldCipher AD = "cripta1|" + context; Keyring AD = "cripta1|tenant-keyset|4:acme". Same AEAD keyset.
        assertThatThrownBy(() -> field.decrypt(asField, "tenant-keyset|4:acme"))
                .isInstanceOf(CriptaException.class).hasMessageContaining("reserved");
        assertThatThrownBy(() -> field.encrypt("x", "anything|12:x")).hasMessageContaining("reserved");
        assertThatThrownBy(() -> field.encryptBytes(new byte[1], "anything|12:x")).hasMessageContaining("reserved");
        // Other contexts with "|" keep working
        assertThat(field.decrypt(field.encrypt("x", "a|b"), "a|b")).isEqualTo("x");
    }

    // ---- A5 (fixed): keysets with other parameters than cripta's are refused unless explicitly allowed ----

    @Test
    void a5_weakerKeysetParametersAreRefused() throws Exception {
        String aes128 = Keysets.toCleartextJson(KeysetHandle.generateNew(PredefinedAeadParameters.AES128_GCM));
        String shortTag = Keysets.toCleartextJson(
                KeysetHandle.generateNew(PredefinedMacParameters.HMAC_SHA256_128BITTAG));

        assertThatThrownBy(() -> Keysets.fromJson(aes128, Purpose.AEAD, null, true))
                .isInstanceOf(CriptaException.class).hasMessageContaining("parameters");
        assertThatThrownBy(() -> Keysets.fromJson(shortTag, Purpose.MAC, null, true))
                .isInstanceOf(CriptaException.class).hasMessageContaining("parameters");
        assertThat(Keysets.fromJson(aes128, Purpose.AEAD, null, true, true).size()).isEqualTo(1);
        assertThatThrownBy(() -> EnvKeyProvider.from(Map.of("CRIPTA_AEAD_KEYSET", aes128,
                "CRIPTA_ALLOW_CLEARTEXT_KEYSET", "true"))).hasMessageContaining("parameters");
        assertThat(EnvKeyProvider.from(Map.of("CRIPTA_AEAD_KEYSET", aes128, "CRIPTA_ALLOW_CLEARTEXT_KEYSET", "true",
                "CRIPTA_ALLOW_NONSTANDARD_KEYSETS", "true")).has(Purpose.AEAD)).isTrue();
    }

    @Test
    void a5_keysetsCriptaGeneratesAndRotatesAreAccepted() {
        for (Purpose p : Purpose.values()) {
            KeysetHandle rotated = Keysets.rotate(Keysets.generate(p), p);
            assertThat(Keysets.fromJson(Keysets.toCleartextJson(rotated), p, null, true).size()).isEqualTo(2);
        }
    }

    // ---- A6 (fixed): a node that learns of a forget can drop the key at once; others wait for the cache TTL ----

    @Test
    void a6_evictDropsTheCachedKeyAtOnce() {
        StaticKeyProvider keys = TestKeys.all();
        MapStore store = new MapStore();
        TenantCipher node1 = new TenantCipher(keys, store, Duration.ofHours(1), Clock.systemUTC());
        TenantCipher node2 = new TenantCipher(keys, store, Duration.ofHours(1), Clock.systemUTC());
        String v = node1.encrypt("acme", "segredo", "c");
        node2.decrypt("acme", v, "c");
        node1.forget("acme");

        node2.evict("acme"); // e.g. on a "tenant forgotten" message

        assertThatThrownBy(() -> node2.decrypt("acme", v, "c"))
                .isInstanceOf(TenantCipher.TenantKeyMissingException.class);
    }

    @Test
    void a6_subjectsCanBeEvictedToo() {
        StaticKeyProvider keys = TestKeys.all();
        MapStore store = new MapStore();
        SubjectCipher node1 = new SubjectCipher(keys, store, Duration.ofHours(1), Clock.systemUTC());
        SubjectCipher node2 = new SubjectCipher(keys, store, Duration.ofHours(1), Clock.systemUTC());
        String v = node1.encrypt("ana", "segredo", "c");
        node2.decrypt("ana", v, "c");
        node1.forget("ana");

        node2.evict("ana");

        assertThatThrownBy(() -> node2.decrypt("ana", v, "c"))
                .isInstanceOf(SubjectCipher.SubjectForgottenException.class);
    }

    /** Still true without evict: the cache TTL bounds how long other nodes keep the key. */
    @Test
    void a6_forgetOnOneNodeIsNotSeenByAnotherUntilTheCacheExpires() {
        StaticKeyProvider keys = TestKeys.all();
        MapStore store = new MapStore();
        MutableClock clock = new MutableClock();
        TenantCipher node1 = new TenantCipher(keys, store, Duration.ofSeconds(60), clock);
        TenantCipher node2 = new TenantCipher(keys, store, Duration.ofSeconds(60), clock);
        String v = node1.encrypt("acme", "segredo", "c");
        node2.decrypt("acme", v, "c");

        node1.forget("acme");

        assertThat(node2.decrypt("acme", v, "c")).isEqualTo("segredo");
        clock.advance(Duration.ofSeconds(61));
        assertThatThrownBy(() -> node2.decrypt("acme", v, "c"))
                .isInstanceOf(TenantCipher.TenantKeyMissingException.class);
    }

    // ---- A7 (fixed): the key column's limit gives a clear error, and older keys can be removed ----

    @Test
    void a7_rotationLimitIsExplainedAndOlderKeysCanBeRemoved() {
        var store = new JdbcSubjectKeyStore(() -> java.sql.DriverManager.getConnection(
                "jdbc:h2:mem:audit-a7;DB_CLOSE_DELAY=-1"), "cripta_tenant_key");
        store.createTableIfMissing();
        TenantCipher tenants = new TenantCipher(TestKeys.all(), store, Duration.ZERO, Clock.systemUTC());
        String old = tenants.encrypt("acme", "antigo", "c");

        int rotations = 0;
        CriptaException failure = null;
        while (rotations < 500) {
            try {
                tenants.rotate("acme");
                rotations++;
            } catch (CriptaException e) {
                failure = e;
                break;
            }
        }

        assertThat(failure).isNotNull().hasMessageContaining("removeOlderKeys");

        String current = tenants.encrypt("acme", "novo", "c");
        assertThat(tenants.removeOlderKeys("acme")).isEqualTo(rotations);
        tenants.rotate("acme"); // room again

        assertThat(tenants.decrypt("acme", current, "c")).isEqualTo("novo");
        assertThatThrownBy(() -> tenants.decrypt("acme", old, "c")).isInstanceOf(CriptaException.class);
    }

    @Test
    void a7_aConcurrentRotationAbortsRemovingOlderKeys() {
        StaticKeyProvider keys = TestKeys.all();
        MapStore inner = new MapStore();
        TenantCipher other = new TenantCipher(keys, inner, Duration.ZERO, Clock.systemUTC());
        java.util.concurrent.atomic.AtomicBoolean armed = new java.util.concurrent.atomic.AtomicBoolean();
        SubjectKeyStore racing = new SubjectKeyStore() {
            @Override public Optional<String> load(String id) { return inner.load(id); }
            @Override public boolean saveIfAbsent(String id, String keyset) { return inner.saveIfAbsent(id, keyset); }
            @Override public boolean delete(String id) { return inner.delete(id); }
            @Override public List<String> ids(String after, int limit) { return inner.ids(after, limit); }

            @Override
            public boolean replace(String id, String expected, String replacement) {
                if (armed.compareAndSet(true, false)) {
                    other.rotate(id); // another node rotates between the read and the compare-and-set
                }
                return inner.replace(id, expected, replacement);
            }
        };
        TenantCipher tenants = new TenantCipher(keys, racing, Duration.ZERO, Clock.systemUTC());
        String underK1 = tenants.encrypt("acme", "k1", "c");
        tenants.rotate("acme");
        String underK2 = tenants.encrypt("acme", "k2", "c"); // "re-encrypted" for K2, then pruning starts

        armed.set(true);
        assertThatThrownBy(() -> tenants.removeOlderKeys("acme"))
                .isInstanceOf(CriptaException.class).hasMessageContaining("rotated");

        // Nothing was removed: K2, now an older key, still reads the values migrated to it
        assertThat(tenants.decrypt("acme", underK2, "c")).isEqualTo("k2");
        assertThat(tenants.decrypt("acme", underK1, "c")).isEqualTo("k1");
    }

    // ---- A8 (fixed): TokenService rejects null input with CriptaException ----

    @Test
    void a8_tokenServiceNullInputsThrowCriptaException() {
        TokenService tokens = new TokenService(TestKeys.all());
        Instant later = Instant.now().plusSeconds(60);

        assertThatThrownBy(() -> tokens.sign(null, later, "c")).isInstanceOf(CriptaException.class);
        assertThatThrownBy(() -> tokens.sign("x", null, "c")).isInstanceOf(CriptaException.class);
        assertThatThrownBy(() -> tokens.sign("x", later, null)).isInstanceOf(CriptaException.class);
        assertThatThrownBy(() -> tokens.hash(null)).isInstanceOf(CriptaException.class);
        assertThatThrownBy(() -> tokens.verify(tokens.sign("x", later, "c"), null)).isInstanceOf(CriptaException.class);
    }

    // ---- A9 (fixed): new row tags bind the kind of id; tags written before still verify ----

    @Test
    void a9_rowTagBindsTheKindOfId() {
        RowTagger tagger = new RowTagger(TestKeys.all());
        List<byte[]> values = List.of("v".getBytes());
        String forLong = tagger.tag("E", 1L, values);

        assertThat(forLong).isNotEqualTo(tagger.tag("E", "1", values));
        assertThat(tagger.verify(forLong, "E", "1", values)).isFalse();
        assertThat(tagger.verify(forLong, "E", 1L, values)).isTrue();
        // Widening the id type (int to long) keeps tags valid
        assertThat(tagger.verify(tagger.tag("E", 1, values), "E", 1L, values)).isTrue();
        assertThat(tagger.tag("E", java.util.UUID.fromString("00000000-0000-0000-0000-000000000001"), values))
                .isNotEqualTo(tagger.tag("E", "00000000-0000-0000-0000-000000000001", values));
    }

    // ---- Refuted hypotheses ----

    @Test
    void r1_passwordHasherRejectsHostileHashesQuicklyAndNeverThrows() {
        PasswordHasher hasher = new PasswordHasher();
        String good = hasher.hash("x");
        String hugeSalt = good.replaceFirst("\\$[^$]+\\$([^$]+)$", "\\$" + "A".repeat(1_000_000) + "\\$$1");
        String hugeVersion = good.replace("v=19", "v=99999999999999999999");
        long start = System.nanoTime();

        assertThat(hasher.verify("x", hugeSalt)).isFalse();
        assertThat(hasher.verify("x", hugeVersion)).isFalse();
        assertThat(hasher.verify("x".repeat(1_000_000), good)).isFalse();
        assertThat(Duration.ofNanos(System.nanoTime() - start)).isLessThan(Duration.ofSeconds(5));
    }

    @Test
    void r2_signedTokensAreBoundToContextExpiryAndPayload() {
        MutableClock clock = new MutableClock();
        TokenService tokens = new TokenService(TestKeys.all(), clock);
        String signed = tokens.sign("user=1", clock.instant().plusSeconds(60), "reset");
        String[] p = signed.split("\\.");

        assertThat(tokens.verify(signed, "reset")).isEqualTo("user=1");
        assertThatThrownBy(() -> tokens.verify(signed, "download")).isInstanceOf(CriptaException.class);
        assertThatThrownBy(() -> tokens.verify(p[0] + "." + (Long.parseLong(p[1]) + 3600) + "." + p[2], "reset"))
                .isInstanceOf(CriptaException.class);
        String otherPayload = Base64.getUrlEncoder().withoutPadding().encodeToString("user=2".getBytes());
        assertThatThrownBy(() -> tokens.verify(otherPayload + "." + p[1] + "." + p[2], "reset"))
                .isInstanceOf(CriptaException.class);
        clock.advance(Duration.ofSeconds(60));
        assertThatThrownBy(() -> tokens.verify(signed, "reset")).hasMessageContaining("expired");
    }

    @Test
    void r3_sqlIdentifiersAreValidatedBeforeReachingSql() {
        assertThatThrownBy(() -> new JdbcSubjectKeyStore(() -> null, "t; drop table x"))
                .isInstanceOf(CriptaException.class);
        assertThatThrownBy(() -> new ColumnMigrator.ReencryptSpec(
                "cliente where 1=1 --", "id", "cpf", "Cliente.cpf", ColumnMigrator.Mode.RANDOMIZED, false, false))
                .isInstanceOf(CriptaException.class).hasMessageContaining("identifier");
    }

    @Test
    void r4_tenantValuesDoNotDecryptAsAnotherTenantOrSubject() {
        StaticKeyProvider keys = TestKeys.all();
        TenantCipher tenants = new TenantCipher(keys, new MapStore());
        tenants.encrypt("globex", "y", "c");
        String v = tenants.encrypt("acme", "x", "c");

        assertThatThrownBy(() -> tenants.decrypt("globex", v, "c")).isInstanceOf(CriptaException.class);
        assertThatCode(() -> tenants.decrypt("acme", v, "c")).doesNotThrowAnyException();
    }

    // ---- helpers ----

    static final class MapStore implements SubjectKeyStore {
        final Map<String, String> keys = new ConcurrentHashMap<>();

        @Override
        public Optional<String> load(String id) {
            return Optional.ofNullable(keys.get(id));
        }

        @Override
        public boolean saveIfAbsent(String id, String keyset) {
            return keys.putIfAbsent(id, keyset) == null;
        }

        @Override
        public boolean delete(String id) {
            return keys.remove(id) != null;
        }

        @Override
        public boolean replace(String id, String expected, String replacement) {
            return keys.replace(id, expected, replacement);
        }

        @Override
        public List<String> ids(String after, int limit) {
            return keys.keySet().stream().sorted().filter(k -> after == null || k.compareTo(after) > 0)
                    .limit(limit).toList();
        }
    }

    static final class MutableClock extends Clock {
        private Instant now = Instant.parse("2026-12-15T12:00:00Z");

        void advance(Duration d) {
            now = now.plus(d);
        }

        @Override
        public java.time.ZoneId getZone() {
            return ZoneOffset.UTC;
        }

        @Override
        public Clock withZone(java.time.ZoneId zone) {
            return this;
        }

        @Override
        public Instant instant() {
            return now;
        }
    }
}
