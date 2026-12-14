package io.github.remixpc.cripta.bench;

import io.github.remixpc.cripta.BlindIndexer;
import io.github.remixpc.cripta.DeterministicCipher;
import io.github.remixpc.cripta.FieldCipher;
import io.github.remixpc.cripta.JdbcSubjectKeyStore;
import io.github.remixpc.cripta.Keysets;
import io.github.remixpc.cripta.Normalize;
import io.github.remixpc.cripta.Purpose;
import io.github.remixpc.cripta.SearchKind;
import io.github.remixpc.cripta.StaticKeyProvider;
import io.github.remixpc.cripta.TenantCipher;
import org.openjdk.jmh.annotations.Benchmark;
import org.openjdk.jmh.annotations.BenchmarkMode;
import org.openjdk.jmh.annotations.Fork;
import org.openjdk.jmh.annotations.Measurement;
import org.openjdk.jmh.annotations.Mode;
import org.openjdk.jmh.annotations.OutputTimeUnit;
import org.openjdk.jmh.annotations.Scope;
import org.openjdk.jmh.annotations.Setup;
import org.openjdk.jmh.annotations.State;
import org.openjdk.jmh.annotations.Warmup;

import java.sql.DriverManager;
import java.time.Clock;
import java.time.Duration;
import java.util.concurrent.TimeUnit;

/** Cost of one call of each primitive, for a short value (a name, a CPF). */
@BenchmarkMode(Mode.AverageTime)
@OutputTimeUnit(TimeUnit.MICROSECONDS)
@Warmup(iterations = 3, time = 1)
@Measurement(iterations = 5, time = 1)
@Fork(1)
@State(Scope.Benchmark)
public class PrimitivesBenchmark {
    static final String VALUE = "Maria Aparecida da Silva";

    FieldCipher field;
    DeterministicCipher deterministic;
    BlindIndexer indexer;
    TenantCipher tenants;
    String encrypted;
    String tenantEncrypted;

    @Setup
    public void setUp() {
        StaticKeyProvider.Builder b = StaticKeyProvider.builder();
        for (Purpose p : Purpose.values()) {
            b.keyset(p, Keysets.generate(p));
        }
        StaticKeyProvider keys = b.build();
        field = new FieldCipher(keys);
        deterministic = new DeterministicCipher(keys);
        indexer = new BlindIndexer(keys);
        JdbcSubjectKeyStore store = new JdbcSubjectKeyStore(
                () -> DriverManager.getConnection("jdbc:h2:mem:bench;DB_CLOSE_DELAY=-1"), "cripta_tenant_key");
        store.createTableIfMissing();
        tenants = new TenantCipher(keys, store, Duration.ofHours(1), Clock.systemUTC());
        encrypted = field.encrypt(VALUE, "Cliente.nome");
        tenantEncrypted = tenants.encrypt("acme", VALUE, "Cliente.nome");
    }

    @Benchmark
    public String fieldEncrypt() {
        return field.encrypt(VALUE, "Cliente.nome");
    }

    @Benchmark
    public String fieldDecrypt() {
        return field.decrypt(encrypted, "Cliente.nome");
    }

    @Benchmark
    public String deterministicEncrypt() {
        return deterministic.encrypt(VALUE, "Cliente.nome");
    }

    @Benchmark
    public String blindIndex() {
        return indexer.index("Cliente.email", VALUE, Normalize.LOWER_TRIM);
    }

    @Benchmark
    public String searchTokensWordPrefixes() {
        return indexer.searchTokens("Cliente.nome", VALUE, SearchKind.WORD_PREFIXES, Normalize.FOLD, 3, 8, 8);
    }

    @Benchmark
    public String tenantDecryptCachedKey() {
        return tenants.decrypt("acme", tenantEncrypted, "Cliente.nome");
    }
}
