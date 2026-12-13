package io.github.remixpc.cripta;

/**
 * Prints a new master key and one keyset per purpose, each encrypted with the master key, ready for environment
 * variables.
 *
 * <pre>
 * java -cp ... io.github.remixpc.cripta.Keygen                 # new master key + all keysets
 * CRIPTA_MASTER_KEY=... java ... Keygen                        # keysets for an existing master key
 * java ... Keygen AEAD MAC                                     # only some purposes
 * </pre>
 *
 * Output goes to stdout: store it in a secret manager, never in git.
 */
public final class Keygen {
    private Keygen() {
    }

    public static void main(String[] args) {
        String master = System.getenv("CRIPTA_MASTER_KEY");
        boolean newMaster = master == null || master.isBlank();
        if (newMaster) {
            master = MasterKey.generateBase64();
            System.out.println("CRIPTA_MASTER_KEY=" + master);
        }
        Purpose[] purposes = args.length == 0 ? Purpose.values()
                : java.util.Arrays.stream(args).map(a -> Purpose.valueOf(a.toUpperCase())).toArray(Purpose[]::new);
        for (Purpose purpose : purposes) {
            String keyset = Keysets.toEncryptedJson(Keysets.generate(purpose), MasterKey.fromBase64(master), purpose);
            System.out.println(purpose.envName() + "=" + keyset);
        }
    }
}
