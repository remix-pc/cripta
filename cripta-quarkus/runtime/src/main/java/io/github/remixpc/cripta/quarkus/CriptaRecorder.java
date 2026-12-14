package io.github.remixpc.cripta.quarkus;

import io.github.remixpc.cripta.BlindIndexer;
import io.github.remixpc.cripta.DeterministicCipher;
import io.github.remixpc.cripta.FieldCipher;
import io.github.remixpc.cripta.KeyProvider;
import io.github.remixpc.cripta.Purpose;
import io.github.remixpc.cripta.RowTagger;
import io.github.remixpc.cripta.TenantCipher;
import io.github.remixpc.cripta.hibernate.CriptaRegistry;
import io.quarkus.arc.runtime.BeanContainer;
import io.quarkus.runtime.annotations.Recorder;

/** Loads the keys at startup (so missing keys stop the app) and hands the ciphers to the Hibernate integration. */
@Recorder
public class CriptaRecorder {
    /** Registers the ciphers whose keysets are configured, and tenant keys when enabled. */
    public void register(BeanContainer beans) {
        KeyProvider keys = beans.beanInstance(KeyProvider.class);
        CriptaConfig config = beans.beanInstance(CriptaConfig.class);
        CriptaRegistry.register(beans.beanInstance(FieldCipher.class));
        if (keys.has(Purpose.DAEAD)) {
            CriptaRegistry.register(beans.beanInstance(DeterministicCipher.class));
        }
        if (keys.has(Purpose.MAC)) {
            CriptaRegistry.register(beans.beanInstance(BlindIndexer.class));
            CriptaRegistry.register(beans.beanInstance(RowTagger.class));
        }
        CriptaRegistry.register(config.tenants().enabled() ? beans.beanInstance(TenantCipher.class) : null);
        CriptaRegistry.setTenantStrict(config.tenants().strict());
    }

}
