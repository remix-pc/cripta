package io.github.remixpc.cofre;

/**
 * Prints a new master key and an AEAD keyset encrypted with it, ready for environment variables.
 *
 * <pre>
 * java -cp cofre-core.jar:tink.jar:... io.github.remixpc.cofre.Keygen            # new master key + keyset
 * COFRE_MASTER_KEY=... java ... io.github.remixpc.cofre.Keygen                   # keyset for an existing master key
 * </pre>
 *
 * Output goes to stdout: store it in a secret manager, never in git.
 */
public final class Keygen {
    private Keygen() {
    }

    public static void main(String[] args) {
        String master = System.getenv("COFRE_MASTER_KEY");
        boolean newMaster = master == null || master.isBlank();
        if (newMaster) {
            master = MasterKey.generateBase64();
        }
        String keyset = Keysets.toEncryptedJson(Keysets.generate(Purpose.AEAD), MasterKey.fromBase64(master),
                Purpose.AEAD);
        if (newMaster) {
            System.out.println("COFRE_MASTER_KEY=" + master);
        }
        System.out.println(Purpose.AEAD.envName() + "=" + keyset);
    }
}
