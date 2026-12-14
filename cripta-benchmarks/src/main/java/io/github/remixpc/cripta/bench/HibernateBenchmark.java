package io.github.remixpc.cripta.bench;

import io.github.remixpc.cripta.BlindIndexer;
import io.github.remixpc.cripta.FieldCipher;
import io.github.remixpc.cripta.Keysets;
import io.github.remixpc.cripta.Purpose;
import io.github.remixpc.cripta.StaticKeyProvider;
import io.github.remixpc.cripta.hibernate.CriptaRegistry;
import io.github.remixpc.cripta.hibernate.Encrypted;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import org.hibernate.SessionFactory;
import org.hibernate.cfg.Configuration;
import org.openjdk.jmh.annotations.Benchmark;
import org.openjdk.jmh.annotations.BenchmarkMode;
import org.openjdk.jmh.annotations.Fork;
import org.openjdk.jmh.annotations.Level;
import org.openjdk.jmh.annotations.Measurement;
import org.openjdk.jmh.annotations.Mode;
import org.openjdk.jmh.annotations.OutputTimeUnit;
import org.openjdk.jmh.annotations.Scope;
import org.openjdk.jmh.annotations.Setup;
import org.openjdk.jmh.annotations.State;
import org.openjdk.jmh.annotations.TearDown;
import org.openjdk.jmh.annotations.Warmup;

import java.util.List;
import java.util.concurrent.TimeUnit;

/**
 * Loading 1,000 rows with three text columns, plain versus {@code @Encrypted}, from an in-memory H2 database. The
 * difference is the cost cripta adds to a large read; a real database adds network time that makes it smaller.
 */
@BenchmarkMode(Mode.AverageTime)
@OutputTimeUnit(TimeUnit.MILLISECONDS)
@Warmup(iterations = 3, time = 2)
@Measurement(iterations = 5, time = 2)
@Fork(1)
@State(Scope.Benchmark)
public class HibernateBenchmark {
    static final int ROWS = 1000;

    @Entity(name = "Plain")
    public static class Plain {
        @Id
        public Long id;
        public String nome;
        public String cpf;
        public String email;
    }

    @Entity(name = "Secret")
    public static class Secret {
        @Id
        public Long id;
        @Encrypted
        public String nome;
        @Encrypted
        public String cpf;
        @Encrypted
        public String email;
    }

    SessionFactory sf;

    @Setup(Level.Trial)
    public void setUp() {
        StaticKeyProvider.Builder b = StaticKeyProvider.builder();
        for (Purpose p : Purpose.values()) {
            b.keyset(p, Keysets.generate(p));
        }
        StaticKeyProvider keys = b.build();
        CriptaRegistry.register(new FieldCipher(keys));
        CriptaRegistry.register(new BlindIndexer(keys));
        sf = new Configuration()
                .setProperty("hibernate.connection.url", "jdbc:h2:mem:hbench;DB_CLOSE_DELAY=-1")
                .setProperty("hibernate.hbm2ddl.auto", "create-drop")
                .addAnnotatedClass(Plain.class).addAnnotatedClass(Secret.class).buildSessionFactory();
        sf.inTransaction(s -> {
            for (long i = 0; i < ROWS; i++) {
                Plain p = new Plain();
                p.id = i;
                p.nome = "Maria Aparecida da Silva " + i;
                p.cpf = "123.456.789-" + i;
                p.email = "maria" + i + "@exemplo.com.br";
                s.persist(p);
                Secret x = new Secret();
                x.id = i;
                x.nome = p.nome;
                x.cpf = p.cpf;
                x.email = p.email;
                s.persist(x);
            }
        });
    }

    @TearDown(Level.Trial)
    public void tearDown() {
        sf.close();
    }

    @Benchmark
    public List<Plain> loadPlain() {
        return sf.fromSession(s -> s.createSelectionQuery("from Plain", Plain.class).getResultList());
    }

    @Benchmark
    public List<Secret> loadEncrypted() {
        return sf.fromSession(s -> s.createSelectionQuery("from Secret", Secret.class).getResultList());
    }
}
