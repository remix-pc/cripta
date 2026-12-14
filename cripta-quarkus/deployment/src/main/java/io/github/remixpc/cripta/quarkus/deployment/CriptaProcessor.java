package io.github.remixpc.cripta.quarkus.deployment;

import io.github.remixpc.cripta.quarkus.CriptaProducers;
import io.github.remixpc.cripta.quarkus.CriptaRecorder;
import io.quarkus.arc.deployment.AdditionalBeanBuildItem;
import io.quarkus.arc.deployment.BeanContainerBuildItem;
import io.quarkus.deployment.annotations.BuildProducer;
import io.quarkus.deployment.annotations.BuildStep;
import io.quarkus.deployment.annotations.ExecutionTime;
import io.quarkus.deployment.annotations.Record;
import io.quarkus.deployment.builditem.FeatureBuildItem;
import io.quarkus.deployment.builditem.nativeimage.ReflectiveClassBuildItem;
import io.quarkus.deployment.builditem.nativeimage.RuntimeInitializedClassBuildItem;

class CriptaProcessor {
    private static final String FEATURE = "cripta";

    @BuildStep
    FeatureBuildItem feature() {
        return new FeatureBuildItem(FEATURE);
    }

    @BuildStep
    AdditionalBeanBuildItem beans() {
        return AdditionalBeanBuildItem.builder().addBeanClass(CriptaProducers.class).setUnremovable().build();
    }

    /** Classes holding a static SecureRandom must start at run time, or every native binary would share its seed. */
    @BuildStep
    void runtimeInit(BuildProducer<RuntimeInitializedClassBuildItem> classes) {
        classes.produce(new RuntimeInitializedClassBuildItem("com.password4j.AlgorithmFinder"));
        classes.produce(new RuntimeInitializedClassBuildItem("io.github.remixpc.cripta.TokenService"));
    }

    /**
     * Classes Hibernate creates by reflection (types, listeners, integrator), and the Jackson 2 adapter that stores
     * {@code @Encrypted} records and objects as JSON.
     */
    @BuildStep
    ReflectiveClassBuildItem reflection() {
        String p = "io.github.remixpc.cripta.hibernate.";
        return ReflectiveClassBuildItem.builder(p + "EncryptedType", p + "CriptaListener", p + "BlindIndexListener",
                        p + "AuditListener", p + "CriptaIntegrator", p + "JsonSupport$Jackson2Json")
                .constructors().methods().build();
    }

    @BuildStep
    @Record(ExecutionTime.RUNTIME_INIT)
    void register(CriptaRecorder recorder, BeanContainerBuildItem beanContainer) {
        recorder.register(beanContainer.getValue());
    }
}
