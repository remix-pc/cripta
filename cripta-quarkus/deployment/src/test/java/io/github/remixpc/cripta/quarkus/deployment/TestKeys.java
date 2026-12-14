package io.github.remixpc.cripta.quarkus.deployment;

import io.github.remixpc.cripta.Keysets;
import io.github.remixpc.cripta.Purpose;
import io.quarkus.test.QuarkusExtensionTest;

/** Fresh cleartext keysets for a test app. */
final class TestKeys {
    private TestKeys() {
    }

    static QuarkusExtensionTest withKeys(QuarkusExtensionTest test, Purpose... purposes) {
        test.overrideConfigKey("cripta.allow-cleartext-keyset", "true")
                .overrideConfigKey("quarkus.datasource.db-kind", "h2")
                .overrideConfigKey("quarkus.datasource.jdbc.url", "jdbc:h2:mem:cripta;DB_CLOSE_DELAY=-1")
                .overrideConfigKey("quarkus.hibernate-orm.schema-management.strategy", "drop-and-create");
        for (Purpose p : purposes) {
            test.overrideConfigKey("cripta.keysets." + p.name().toLowerCase(),
                    Keysets.toCleartextJson(Keysets.generate(p)));
        }
        return test;
    }
}
