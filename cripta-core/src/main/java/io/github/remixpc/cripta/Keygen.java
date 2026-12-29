package io.github.remixpc.cripta;

import java.io.PrintStream;
import java.util.Arrays;
import java.util.Locale;
import java.util.Map;

/** Prints wrapped keysets only. Supply CRIPTA_MASTER_KEY or CRIPTA_KMS_URI before starting. */
public final class Keygen {
    private Keygen() {}

    public static void main(String[] args) {
        generate(System.getenv(), System.out, args);
    }

    static void generate(Map<String, String> env, PrintStream output, String... args) {
        var master = EnvKeyProvider.masterKey(env);
        if (master == null) {
            throw new CriptaException("Configure CRIPTA_MASTER_KEY or CRIPTA_KMS_URI before generating keysets");
        }
        Purpose[] purposes;
        try {
            purposes = args.length == 0 ? Purpose.values() : Arrays.stream(args)
                    .map(a -> Purpose.valueOf(a.toUpperCase(Locale.ROOT))).toArray(Purpose[]::new);
        } catch (IllegalArgumentException ignored) {
            throw new CriptaException("Unknown key purpose");
        }
        for (Purpose purpose : purposes) {
            String wrapped = Keysets.toEncryptedJson(Keysets.generate(purpose), master, purpose);
            output.println(purpose.envName() + "=" + wrapped);
        }
    }
}
