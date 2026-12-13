package io.github.remixpc.cripta.spring;

import io.github.remixpc.cripta.Purpose;
import org.springframework.context.annotation.Condition;
import org.springframework.context.annotation.ConditionContext;
import org.springframework.core.env.Environment;
import org.springframework.core.type.AnnotatedTypeMetadata;

/** Matches when a keyset for the purpose is configured (inline, file or environment variable). */
abstract class OnKeysetCondition implements Condition {
    private final Purpose purpose;

    OnKeysetCondition(Purpose purpose) {
        this.purpose = purpose;
    }

    static boolean configured(Environment env, Purpose purpose) {
        return hasText(env.getProperty(purpose.propertyName()))
                || hasText(env.getProperty(purpose.propertyName() + "-file"))
                || hasText(env.getProperty(purpose.envName()));
    }

    private static boolean hasText(String s) {
        return s != null && !s.isBlank();
    }

    @Override
    public boolean matches(ConditionContext context, AnnotatedTypeMetadata metadata) {
        return configured(context.getEnvironment(), purpose);
    }

    static class Daead extends OnKeysetCondition {
        Daead() {
            super(Purpose.DAEAD);
        }
    }

    static class Mac extends OnKeysetCondition {
        Mac() {
            super(Purpose.MAC);
        }
    }

    static class Streaming extends OnKeysetCondition {
        Streaming() {
            super(Purpose.STREAMING);
        }
    }
}
