package io.github.remixpc.cripta.cli;

import io.github.remixpc.cripta.BlindIndexer;
import io.github.remixpc.cripta.EnvKeyProvider;
import io.github.remixpc.cripta.FieldCipher;
import io.github.remixpc.cripta.MasterKey;
import io.github.remixpc.cripta.Normalize;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

import java.io.PrintWriter;
import java.io.StringWriter;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.ResultSet;
import java.sql.Statement;
import java.util.HashMap;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

class CriptaCliTest {
    final StringWriter out = new StringWriter();
    final StringWriter err = new StringWriter();

    @AfterEach
    void reset() {
        CriptaCli.env = System.getenv();
    }

    int run(String... args) {
        return CriptaCli.run(new PrintWriter(out, true), new PrintWriter(err, true), args);
    }


    /** The version comes from the build, so a release cannot ship with the previous one. */
    @Test
    void versionIsTheProjectVersion() {
        assertThat(run("--version")).isZero();

        assertThat(out.toString().strip()).isEqualTo("cripta " + System.getProperty("cripta.project.version"));
    }
    /** Parses KEY=VALUE lines printed by keygen/rotate. */
    Map<String, String> printed() {
        Map<String, String> vars = new HashMap<>();
        for (String line : out.toString().split("\\R")) {
            int eq = line.indexOf('=');
            if (line.startsWith("CRIPTA_") && eq > 0) {
                vars.put(line.substring(0, eq), line.substring(eq + 1));
            }
        }
        return vars;
    }

    @Test
    void keygenRotateAndReencryptEndToEnd() throws Exception {
        CriptaCli.env = Map.of("CRIPTA_MASTER_KEY", MasterKey.generateBase64());
        assertThat(run("keygen")).isZero();
        assertThat(printed()).doesNotContainKey("CRIPTA_MASTER_KEY");
        Map<String, String> env = new HashMap<>(printed());
        env.putAll(CriptaCli.env);
        assertThat(env).containsKeys("CRIPTA_MASTER_KEY", "CRIPTA_AEAD_KEYSET", "CRIPTA_DAEAD_KEYSET",
                "CRIPTA_MAC_KEYSET", "CRIPTA_STREAMING_KEYSET");
        assertThat(env.get("CRIPTA_AEAD_KEYSET")).contains("encryptedKeyset");
        CriptaCli.env = env;

        String url = "jdbc:h2:mem:cli;DB_CLOSE_DELAY=-1";
        FieldCipher v1 = new FieldCipher(EnvKeyProvider.from(env));
        try (Connection c = DriverManager.getConnection(url); Statement s = c.createStatement()) {
            s.execute("create table cliente (id int primary key, cpf varchar(1024), email varchar(1024), email_bidx varchar(64), email_search varchar(2048))");
            s.execute("insert into cliente values (1, '" + v1.encrypt("111", "Cliente.cpf") + "', '"
                    + v1.encrypt("Ana@X.com", "Cliente.email") + "', null, null)");
            s.execute("insert into cliente values (2, '222.333', null, null, null)");
        }

        out.getBuffer().setLength(0);
        assertThat(run("rotate", "AEAD")).isZero();
        env.putAll(printed());
        out.getBuffer().setLength(0);
        assertThat(run("rotate", "MAC")).isZero();
        env.putAll(printed());
        FieldCipher v2 = new FieldCipher(EnvKeyProvider.from(env));

        out.getBuffer().setLength(0);
        assertThat(run("reencrypt", "--jdbc-url", url, "--table", "cliente", "--column", "cpf",
                "--context", "Cliente.cpf", "--from-plaintext")).isZero();
        assertThat(out.toString()).contains("2 rows scanned, 2 re-encrypted");
        assertThat(run("reindex", "--jdbc-url", url, "--table", "cliente", "--source", "email",
                "--source-context", "Cliente.email", "--index", "email_bidx", "--index-name", "Cliente.email",
                "--normalize", "LOWER_TRIM")).isZero();
        assertThat(run("reindex-search", "--jdbc-url", url, "--table", "cliente", "--source", "email",
                "--source-context", "Cliente.email", "--index", "email_search", "--index-name", "Cliente.email"))
                .isZero();

        try (Connection c = DriverManager.getConnection(url); Statement s = c.createStatement();
             ResultSet rs = s.executeQuery("select cpf, email_bidx, email_search from cliente order by id")) {
            rs.next();
            assertThat(rs.getString(3)).isEqualTo(new BlindIndexer(EnvKeyProvider.from(env)).searchTokens(
                    "Cliente.email", "Ana@X.com", io.github.remixpc.cripta.SearchKind.WORD_PREFIXES, Normalize.FOLD, 3, 8, 8));
            assertThat(v2.usesPrimaryKey(rs.getString(1))).isTrue();
            assertThat(v2.decrypt(rs.getString(1), "Cliente.cpf")).isEqualTo("111");
            assertThat(rs.getString(2)).isEqualTo(new BlindIndexer(EnvKeyProvider.from(env))
                    .index("Cliente.email", "ana@x.com", Normalize.LOWER_TRIM));
            rs.next();
            assertThat(v2.decrypt(rs.getString(1), "Cliente.cpf")).isEqualTo("222.333");
        }
    }

    @Test
    void keygenFailsClosedInAutomation() {
        CriptaCli.env = Map.of("CI", "true");
        assertThat(run("keygen")).isEqualTo(1);
        assertThat(run("keygen", "--show-master-key")).isEqualTo(1);
        assertThat(out.toString()).isEmpty();
    }

    @Test
    void parserAndFileErrorsHideArguments() {
        CriptaCli.env = Map.of();
        assertThat(run("keygen", "CANARY_SECRET")).isNotZero();
        assertThat(run("rotate", "AEAD", "--in", "missing/CANARY_SECRET")).isNotZero();
        assertThat(err.toString()).doesNotContain("CANARY_SECRET");
    }

    @Test
    void errorsAreShortAndNeverLeakValues() {
        CriptaCli.env = Map.of("CRIPTA_MASTER_KEY", MasterKey.generateBase64());

        assertThat(run("rotate", "AEAD")).isEqualTo(1);
        assertThat(err.toString()).contains("No keyset").doesNotContain("Exception");
    }
}
