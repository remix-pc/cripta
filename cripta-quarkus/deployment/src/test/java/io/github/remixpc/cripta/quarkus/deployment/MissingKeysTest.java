package io.github.remixpc.cripta.quarkus.deployment;

import io.github.remixpc.cripta.CriptaException;
import io.quarkus.test.QuarkusExtensionTest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;

import static org.assertj.core.api.Assertions.assertThat;

/** No AEAD keyset: the app must not start. */
class MissingKeysTest {
    @RegisterExtension
    static final QuarkusExtensionTest app = TestKeys.withKeys(new QuarkusExtensionTest()
                    .withApplicationRoot(jar -> jar.addClasses(Cliente.class, TestKeys.class)))
            .assertException(e -> {
                Throwable root = e;
                while (root.getCause() != null) {
                    root = root.getCause();
                }
                assertThat(root).isInstanceOf(CriptaException.class).hasMessageContaining("no AEAD keyset");
            });

    @Test
    void doesNotStart() {
        // assertException checks the failure
    }
}
