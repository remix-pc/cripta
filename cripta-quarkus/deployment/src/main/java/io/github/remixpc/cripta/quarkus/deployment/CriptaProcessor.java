package io.github.remixpc.cripta.quarkus.deployment;

import io.github.remixpc.cripta.quarkus.CriptaProducers;
import io.github.remixpc.cripta.quarkus.CriptaRecorder;
import io.quarkus.arc.deployment.AdditionalBeanBuildItem;
import io.quarkus.arc.deployment.BeanContainerBuildItem;
import io.quarkus.deployment.annotations.BuildStep;
import io.quarkus.deployment.annotations.ExecutionTime;
import io.quarkus.deployment.annotations.Record;
import io.quarkus.deployment.builditem.FeatureBuildItem;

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

    @BuildStep
    @Record(ExecutionTime.RUNTIME_INIT)
    void register(CriptaRecorder recorder, BeanContainerBuildItem beanContainer) {
        recorder.register(beanContainer.getValue());
    }
}
