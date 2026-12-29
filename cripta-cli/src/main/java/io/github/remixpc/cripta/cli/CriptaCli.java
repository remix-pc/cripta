package io.github.remixpc.cripta.cli;

import com.google.crypto.tink.Aead;
import com.google.crypto.tink.KeysetHandle;
import io.github.remixpc.cripta.BlindIndexer;
import io.github.remixpc.cripta.ColumnMigrator;

import io.github.remixpc.cripta.DeterministicCipher;
import io.github.remixpc.cripta.EnvKeyProvider;
import io.github.remixpc.cripta.FieldCipher;
import io.github.remixpc.cripta.KeyProvider;
import io.github.remixpc.cripta.Keysets;
import io.github.remixpc.cripta.MasterKey;
import io.github.remixpc.cripta.Normalize;
import io.github.remixpc.cripta.Purpose;
import io.github.remixpc.cripta.SearchKind;
import io.github.remixpc.cripta.TenantCipher;
import io.github.remixpc.cripta.JdbcSubjectKeyStore;
import picocli.CommandLine;
import picocli.CommandLine.Command;
import picocli.CommandLine.Option;
import picocli.CommandLine.Parameters;

import java.io.PrintWriter;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.DriverManager;
import java.util.List;
import java.util.Map;
import java.util.concurrent.Callable;

/**
 * Keys come from the same environment variables as the application: {@code CRIPTA_MASTER_KEY} or
 * {@code CRIPTA_KMS_URI}, and {@code CRIPTA_<PURPOSE>_KEYSET}. The database password comes from
 * {@code CRIPTA_DB_PASSWORD}, never from the command line (it would end up in shell history).
 */
@Command(name = "cripta", mixinStandardHelpOptions = true, versionProvider = CriptaCli.Version.class,
        subcommands = {CriptaCli.Keygen.class, CriptaCli.Rotate.class, CriptaCli.Reencrypt.class, CriptaCli.Reindex.class,
                CriptaCli.ReindexSearch.class})
public final class CriptaCli {
    /** Environment; replaceable in tests. */
    static Map<String, String> env = System.getenv();

    /** The build writes the project version into version.properties, so a release always reports its own. */
    static final class Version implements CommandLine.IVersionProvider {
        @Override
        public String[] getVersion() throws Exception {
            java.util.Properties p = new java.util.Properties();
            try (var in = CriptaCli.class.getResourceAsStream("version.properties")) {
                if (in != null) {
                    p.load(in);
                }
            }
            return new String[]{"cripta " + p.getProperty("version", "(unknown version)")};
        }
    }

    public static void main(String[] args) {
        System.exit(run(new PrintWriter(System.out, true), new PrintWriter(System.err, true), args));
    }

    private static final class UsageError extends RuntimeException {
        UsageError(String safeMessage) { super(safeMessage); }
    }

    static int run(PrintWriter out, PrintWriter err, String... args) {
        CommandLine cmd = new CommandLine(new CriptaCli());
        cmd.setOut(out);
        cmd.setErr(err);
        cmd.setParameterExceptionHandler((failure, argv) -> {
            err.println("cripta: invalid arguments");
            return 2;
        });
        cmd.setExecutionExceptionHandler((e, c, parsed) -> {
            c.getErr().println("cripta: " + (e instanceof UsageError ? e.getMessage() : "operation failed"));
            return 1;
        });
        return cmd.execute(args);
    }

    static Aead masterKey() {
        Aead master = EnvKeyProvider.masterKey(env);
        if (master == null) {
            throw new UsageError("Set CRIPTA_MASTER_KEY or CRIPTA_KMS_URI");
        }
        return master;
    }

    @Command(name = "keygen", description = "Generate new encrypted keysets.")
    static final class Keygen implements Callable<Integer> {
        @CommandLine.Spec CommandLine.Model.CommandSpec spec;
        @Parameters(arity = "0..*", description = "Purposes: ${COMPLETION-CANDIDATES} (default: all)")
        List<Purpose> purposes;

        @Option(names = "--show-master-key", description = "Generate and display a master key on an interactive console only")
        boolean showMasterKey;

        @Option(names = "--master-key-file", description = "Create a new owner-only POSIX master key file")
        Path masterFile;

        @Override
        public Integer call() throws Exception {
            PrintWriter out = spec.commandLine().getOut();
            Aead master = EnvKeyProvider.masterKey(env);
            if ((masterFile != null && showMasterKey) || (master != null && (masterFile != null || showMasterKey))) {
                throw new UsageError("Choose one master key source");
            }
            if (master == null) {
                if (masterFile == null && (!showMasterKey || System.console() == null || env.containsKey("CI"))) {
                    throw new UsageError("Configure a KMS, CRIPTA_MASTER_KEY or --master-key-file");
                }
                String generated = MasterKey.generateBase64();
                if (masterFile != null) {
                    var perms = java.nio.file.attribute.PosixFilePermissions.fromString("rw-------");
                    try (var channel = Files.newByteChannel(masterFile, java.util.Set.of(
                            java.nio.file.StandardOpenOption.CREATE_NEW, java.nio.file.StandardOpenOption.WRITE),
                            java.nio.file.attribute.PosixFilePermissions.asFileAttribute(perms))) {
                        var bytes = java.nio.charset.StandardCharsets.US_ASCII.encode(generated);
                        while (bytes.hasRemaining()) channel.write(bytes);
                    }
                } else {
                    System.console().printf("CRIPTA_MASTER_KEY=%s%n", generated);
                }
                master = MasterKey.fromBase64(generated);
            }
            for (Purpose p : purposes == null || purposes.isEmpty() ? List.of(Purpose.values()) : purposes) {
                out.println(p.envName() + "=" + Keysets.toEncryptedJson(Keysets.generate(p), master, p));
            }
            return 0;
        }
    }

    @Command(name = "rotate", description = "Add a new primary key to a keyset. Old keys keep decrypting.")
    static final class Rotate implements Callable<Integer> {
        @CommandLine.Spec CommandLine.Model.CommandSpec spec;
        @Parameters(index = "0", description = "Purpose: ${COMPLETION-CANDIDATES}")
        Purpose purpose;
        @Option(names = "--in", description = "Keyset file (default: the CRIPTA_<PURPOSE>_KEYSET variable)")
        Path in;

        @Override
        public Integer call() throws Exception {
            String json = in != null ? Files.readString(in) : env.get(purpose.envName());
            if (json == null || json.isBlank()) {
                throw new UsageError("No keyset: pass --in or set " + purpose.envName());
            }
            Aead master = masterKey();
            // Nonstandard keys are accepted here: rotating to a standard key is how to move away from them.
            KeysetHandle rotated = Keysets.rotate(Keysets.fromJson(json, purpose, master, false, true), purpose);
            spec.commandLine().getOut().println(purpose.envName() + "=" + Keysets.toEncryptedJson(rotated, master, purpose));
            spec.commandLine().getErr().println("Deploy the new keyset, then run reencrypt"
                    + (purpose == Purpose.MAC ? "/reindex/reindex-search" : "") + " for each column.");
            return 0;
        }
    }

    static class Db {
        @Option(names = "--jdbc-url", required = true) String url;
        @Option(names = "--user") String user;
        @Option(names = "--table", required = true) String table;
        @Option(names = "--id", defaultValue = "id", description = "Primary key column (default: ${DEFAULT-VALUE})") String id;
        @Option(names = "--batch", defaultValue = "500") int batch;
        @Option(names = "--tenant-column", description = "Column with each row's tenant, when values use tenant keys") String tenantColumn;
        @Option(names = "--tenant-key-table", defaultValue = "cripta_tenant_key") String tenantKeyTable;

        TenantCipher tenants() {
            if (tenantColumn == null) {
                return null;
            }
            return new TenantCipher(EnvKeyProvider.from(env), new JdbcSubjectKeyStore(
                    () -> DriverManager.getConnection(url, user, env.get("CRIPTA_DB_PASSWORD")), tenantKeyTable));
        }

        ColumnMigrator migrator() {
            KeyProvider keys = EnvKeyProvider.from(env);
            return new ColumnMigrator(() -> DriverManager.getConnection(url, user, env.get("CRIPTA_DB_PASSWORD")),
                    keys.has(Purpose.AEAD) ? new FieldCipher(keys) : null,
                    keys.has(Purpose.DAEAD) ? new DeterministicCipher(keys) : null,
                    keys.has(Purpose.MAC) ? new BlindIndexer(keys) : null, batch);
        }
    }

    @Command(name = "reencrypt", description = "Re-encrypt a column with the primary key. Safe to run again.")
    static final class Reencrypt implements Callable<Integer> {
        @CommandLine.Spec CommandLine.Model.CommandSpec spec;
        @CommandLine.Mixin Db db;
        @Option(names = "--column", required = true) String column;
        @Option(names = "--context", required = true, description = "e.g. Cliente.cpf") String context;
        @Option(names = "--deterministic") boolean deterministic;
        @Option(names = "--binary", description = "byte[] column") boolean binary;
        @Option(names = "--from-plaintext", description = "Also encrypt values that are still plaintext") boolean fromPlaintext;

        @Override
        public Integer call() throws Exception {
            var result = db.migrator().reencrypt(new ColumnMigrator.ReencryptSpec(db.table, db.id, column, context,
                    deterministic ? ColumnMigrator.Mode.DETERMINISTIC : ColumnMigrator.Mode.RANDOMIZED, binary, fromPlaintext));
            spec.commandLine().getOut().printf("%s.%s: %d rows scanned, %d re-encrypted, %d skipped (changed meanwhile)%n",
                    db.table, column, result.scanned(), result.updated(), result.skipped());
            return 0;
        }
    }

    @Command(name = "reindex", description = "Recompute a blind index column from its encrypted source.")
    static final class Reindex implements Callable<Integer> {
        @CommandLine.Spec CommandLine.Model.CommandSpec spec;
        @CommandLine.Mixin Db db;
        @Option(names = "--source", required = true) String source;
        @Option(names = "--source-context", required = true, description = "e.g. Cliente.email") String sourceContext;
        @Option(names = "--source-deterministic") boolean deterministic;
        @Option(names = "--index", required = true, description = "Index column") String index;
        @Option(names = "--index-name", required = true, description = "@BlindIndex name; default is Entity.of, e.g. Cliente.email") String indexName;
        @Option(names = "--normalize", defaultValue = "NONE") Normalize normalize;
        @Option(names = "--bytes", defaultValue = "16") int bytes;

        @Override
        public Integer call() throws Exception {
            var result = db.migrator().reindex(new ColumnMigrator.ReindexSpec(db.table, db.id, source, sourceContext,
                    deterministic ? ColumnMigrator.Mode.DETERMINISTIC : ColumnMigrator.Mode.RANDOMIZED,
                    index, indexName, normalize, bytes), db.tenantColumn, db.tenants());
            spec.commandLine().getOut().printf("%s.%s: %d rows reindexed%n", db.table, index, result.updated());
            return 0;
        }
    }

    @Command(name = "reindex-search", description = "Recompute a @SearchIndex column from its encrypted source.")
    static final class ReindexSearch implements Callable<Integer> {
        @CommandLine.Spec CommandLine.Model.CommandSpec spec;
        @CommandLine.Mixin Db db;
        @Option(names = "--source", required = true) String source;
        @Option(names = "--source-context", required = true, description = "e.g. Cliente.nome") String sourceContext;
        @Option(names = "--source-deterministic") boolean deterministic;
        @Option(names = "--index", required = true, description = "Search index column") String index;
        @Option(names = "--index-name", required = true, description = "@SearchIndex name; default is Entity.of, e.g. Cliente.nome") String indexName;
        @Option(names = "--kind", defaultValue = "WORD_PREFIXES") SearchKind kind;
        @Option(names = "--normalize", defaultValue = "FOLD") Normalize normalize;
        @Option(names = "--min-length", defaultValue = "3") int minLength;
        @Option(names = "--max-length", defaultValue = "8") int maxLength;
        @Option(names = "--bytes", defaultValue = "8") int bytes;

        @Override
        public Integer call() throws Exception {
            var result = db.migrator().reindexSearch(new ColumnMigrator.SearchReindexSpec(db.table, db.id, source,
                    sourceContext, deterministic ? ColumnMigrator.Mode.DETERMINISTIC : ColumnMigrator.Mode.RANDOMIZED,
                    index, indexName, kind, normalize, minLength, maxLength, bytes), db.tenantColumn, db.tenants());
            spec.commandLine().getOut().printf("%s.%s: %d rows reindexed%n", db.table, index, result.updated());
            return 0;
        }
    }
}
