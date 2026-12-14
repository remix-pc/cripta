package io.github.remixpc.cripta;

import com.password4j.Argon2Function;
import com.password4j.Password;
import com.password4j.types.Argon2;

/**
 * Password hashing with Argon2id (via Password4j). Stores a self-describing PHC string such as
 * {@code $argon2id$v=19$m=19456,t=2,p=1$<salt>$<hash>}, so parameters can be raised later without breaking old hashes.
 *
 * <pre>{@code
 * String stored = hasher.hash(password);                 // on sign-up
 * if (hasher.verify(password, stored)) {                  // on login
 *     if (hasher.needsRehash(stored)) save(hasher.hash(password));
 * }
 * }</pre>
 *
 * <p>Passwords are hashed, never encrypted: there is no way back, by design.
 */
public final class PasswordHasher {
    /** Argon2 parameters. {@link #owasp()} is the OWASP Password Storage Cheat Sheet minimum. */
    public record Params(int memoryKiB, int iterations, int parallelism, int hashLength) {
        public Params {
            if (memoryKiB < 19_456 || iterations < 2 || parallelism < 1 || hashLength < 32) {
                throw new CriptaException("Argon2 parameters below the OWASP minimum (m=19456 KiB, t=2, p=1, 32 bytes)");
            }
        }

        public static Params owasp() {
            return new Params(19_456, 2, 1, 32);
        }
    }

    private final Params params;
    private final String pepper;
    private final Argon2Function function;

    public PasswordHasher() {
        this(Params.owasp(), null);
    }

    /**
     * @param pepper optional secret added to every password, kept outside the database (e.g. a secret manager).
     *               A leaked database alone is then not enough to start cracking. Changing it invalidates all hashes.
     */
    public PasswordHasher(Params params, String pepper) {
        this.params = params;
        this.pepper = pepper == null || pepper.isEmpty() ? null : pepper;
        this.function = Argon2Function.getInstance(params.memoryKiB(), params.iterations(), params.parallelism(),
                params.hashLength(), Argon2.ID);
    }

    public String hash(CharSequence password) {
        if (password == null || password.isEmpty()) {
            throw new CriptaException("Password must not be empty");
        }
        var builder = Password.hash(password).addRandomSalt(16);
        if (pepper != null) {
            builder = builder.addPepper(pepper);
        }
        return builder.with(function).getResult();
    }

    /** True if the password matches. Malformed or foreign hashes return false instead of throwing. */
    public boolean verify(CharSequence password, String stored) {
        return CriptaObservers.check("password", "verify", verify0(password, stored));
    }

    private boolean verify0(CharSequence password, String stored) {
        if (password == null || stored == null || !stored.startsWith("$argon2id$")) {
            return false;
        }
        try {
            var checker = Password.check(password, stored);
            if (pepper != null) {
                checker = checker.addPepper(pepper);
            }
            return checker.with(Argon2Function.getInstanceFromHash(stored));
        } catch (RuntimeException e) {
            return false;
        }
    }

    /** True if the hash was made with weaker parameters than the current ones and should be replaced after login. */
    public boolean needsRehash(String stored) {
        try {
            Argon2Function old = Argon2Function.getInstanceFromHash(stored);
            return old.getVariant() != Argon2.ID
                    || old.getMemory() < params.memoryKiB()
                    || old.getIterations() < params.iterations()
                    || old.getParallelism() < params.parallelism()
                    || old.getOutputLength() < params.hashLength();
        } catch (RuntimeException e) {
            return true;
        }
    }

    @Override
    public String toString() {
        return "PasswordHasher[argon2id " + params + ", pepper=" + (pepper == null ? "no" : "yes") + "]";
    }
}
