package io.github.remixpc.cripta;

import net.jqwik.api.Arbitraries;
import net.jqwik.api.Arbitrary;
import net.jqwik.api.ForAll;
import net.jqwik.api.Property;
import net.jqwik.api.Provide;
import net.jqwik.api.constraints.IntRange;
import net.jqwik.api.constraints.StringLength;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.sql.DriverManager;
import java.time.Clock;
import java.time.Duration;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * Property tests and fuzzing: round trips hold for any input, and every parser fails only with CriptaException
 * (or false), never with an unexpected exception that could leak details or crash a caller.
 */
class FormatFuzzTest {
    static final StaticKeyProvider KEYS = TestKeys.all();
    static final FieldCipher FIELD = new FieldCipher(KEYS);
    static final DeterministicCipher DET = new DeterministicCipher(KEYS);
    static final BlindIndexer INDEXER = new BlindIndexer(KEYS);
    static final TokenService TOKENS = new TokenService(KEYS);
    static final StreamCipher STREAMS = new StreamCipher(KEYS);
    static final TenantCipher TENANTS;

    static {
        var store = new JdbcSubjectKeyStore(() -> DriverManager.getConnection("jdbc:h2:mem:fuzz;DB_CLOSE_DELAY=-1"),
                "cripta_tenant_key");
        store.createTableIfMissing();
        TENANTS = new TenantCipher(KEYS, store, Duration.ofHours(1), Clock.systemUTC());
    }

    @Provide
    Arbitrary<String> contexts() {
        return Arbitraries.strings().ofMinLength(1).ofMaxLength(40).filter(s -> !s.isBlank());
    }

    @Property(tries = 300)
    void fieldRoundTripsAnyTextAndContext(@ForAll String text, @ForAll("contexts") String context) {
        assertThat(FIELD.decrypt(FIELD.encrypt(text, context), context)).isEqualTo(text);
        assertThat(DET.decrypt(DET.encrypt(text, context), context)).isEqualTo(text);
        assertThat(TENANTS.decrypt("t1", TENANTS.encrypt("t1", text, context), context)).isEqualTo(text);
    }

    @Property(tries = 300)
    void anyChangedCharacterIsDetected(@ForAll @StringLength(min = 1, max = 60) String text,
                                       @ForAll @IntRange(min = 0, max = 10_000) int position,
                                       @ForAll char replacement) {
        String stored = FIELD.encrypt(text, "c");
        int i = FieldCipher.TEXT_PREFIX.length() + position % (stored.length() - FieldCipher.TEXT_PREFIX.length());
        String tampered = stored.substring(0, i) + replacement + stored.substring(i + 1);
        if (!tampered.equals(stored)) {
            assertThatThrownBy(() -> FIELD.decrypt(tampered, "c")).isInstanceOf(CriptaException.class)
                    .hasMessageNotContaining(text.length() > 3 ? text : "\u0000never");
        }
    }

    @Property(tries = 500)
    void parsersFailOnlyWithCriptaException(@ForAll String garbage) {
        for (String input : List.of(garbage, "cripta1:" + garbage, "cripta1d:" + garbage, "cripta1t:" + garbage)) {
            expectCripta(() -> FIELD.decrypt(input, "c"));
            expectCripta(() -> DET.decrypt(input, "c"));
            expectCripta(() -> TENANTS.decrypt("t1", input, "c"));
            expectCripta(() -> TOKENS.verify(input, "c"));
            expectCripta(() -> TOKENS.verify(input + "." + garbage + "." + garbage, "c"));
            // Rotation status scans call these on every stored value: they must never throw on garbage.
            FIELD.usesPrimaryKey(input);
            DET.usesPrimaryKey(input);
            expectCripta(() -> TENANTS.usesPrimaryKey("t1", input));
        }
        assertThat(new PasswordHasher().verify("x", "$argon2id$" + garbage)).isFalse();
        expectCripta(() -> INDEXER.searchTerms("i", garbage, SearchKind.WORD_PREFIXES, Normalize.FOLD, 3, 8, 8));
        Masker.cpf(garbage);
        Masker.email(garbage);
        Masker.phone(garbage);
        Masker.card(garbage);
    }

    @Property(tries = 300)
    void binaryParsersFailOnlyWithCriptaException(@ForAll byte[] garbage) {
        byte[][] inputs = {garbage, prepend((byte) 1, garbage), prepend((byte) 2, garbage)};
        for (byte[] input : inputs) {
            expectCripta(() -> FIELD.decryptBytes(input, "c"));
            expectCripta(() -> TENANTS.decryptBytes("t1", input, "c"));
        }
        try (var in = STREAMS.decrypting(new ByteArrayInputStream(garbage), "c")) {
            in.readAllBytes();
        } catch (IOException | CriptaException expected) {
            // streams report corruption as IOException, as InputStream callers expect
        }
    }

    @Property(tries = 300)
    void blindIndexIgnoresWhatNormalizationRemoves(@ForAll("emails") String email) {
        assertThat(INDEXER.index("e", "  " + email.toUpperCase() + " ", Normalize.LOWER_TRIM))
                .isEqualTo(INDEXER.index("e", email.toLowerCase(), Normalize.LOWER_TRIM));
    }

    @Property(tries = 200)
    void everyWordIsFoundByItsPrefix(@ForAll("names") String name, @ForAll @IntRange(min = 3, max = 12) int cut) {
        String stored = INDEXER.searchTokens("n", name, SearchKind.WORD_PREFIXES, Normalize.FOLD, 3, 8, 8);
        for (String word : Normalize.FOLD.apply(name).split("[^\\p{L}\\p{N}]+")) {
            if (word.codePointCount(0, word.length()) >= 3) {
                String query = word.substring(0, word.offsetByCodePoints(0, Math.min(cut, word.codePointCount(0, word.length()))));
                assertThat(INDEXER.searchTerms("n", query, SearchKind.WORD_PREFIXES, Normalize.FOLD, 3, 8, 8))
                        .allMatch(t -> stored.contains(" " + t + " "));
            }
        }
    }

    /** E-mail characters: full Unicode case mapping is not reversible ("ß" upper-cases to "SS"). */
    @Provide
    Arbitrary<String> emails() {
        return Arbitraries.strings().withChars("abcxyzABCXYZ0189._-+@").ofMaxLength(40);
    }

    @Provide
    Arbitrary<String> names() {
        Arbitrary<String> word = Arbitraries.strings().withChars("abcdeéãçöxyzABCDÉ0123").ofMinLength(1).ofMaxLength(14);
        return word.list().ofMinSize(1).ofMaxSize(5).map(ws -> String.join(" ", ws));
    }

    private static byte[] prepend(byte b, byte[] rest) {
        byte[] out = new byte[rest.length + 1];
        out[0] = b;
        System.arraycopy(rest, 0, out, 1, rest.length);
        return out;
    }

    private static void expectCripta(Runnable call) {
        try {
            call.run();
        } catch (CriptaException expected) {
            // fine
        }
    }
}
