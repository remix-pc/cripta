package io.github.remixpc.cripta.quarkus.it;

import io.github.remixpc.cripta.Keysets;
import io.github.remixpc.cripta.Purpose;
import io.quarkus.test.common.QuarkusTestResourceLifecycleManager;

import java.util.HashMap;
import java.util.Map;

/** Fresh cleartext keysets for the app under test, JVM or native. */
public class TestKeysResource implements QuarkusTestResourceLifecycleManager {
    @Override
    public Map<String, String> start() {
        Map<String, String> config = new HashMap<>();
        config.put("cripta.allow-cleartext-keyset", "true");
        for (Purpose p : new Purpose[]{Purpose.AEAD, Purpose.DAEAD, Purpose.MAC}) {
            config.put("cripta.keysets." + p.name().toLowerCase(), Keysets.toCleartextJson(Keysets.generate(p)));
        }
        return config;
    }

    @Override
    public void stop() {
    }
}
