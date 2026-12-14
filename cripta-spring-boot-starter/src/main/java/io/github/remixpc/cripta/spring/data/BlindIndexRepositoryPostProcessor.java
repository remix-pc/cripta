package io.github.remixpc.cripta.spring.data;

import jakarta.persistence.EntityManager;
import jakarta.persistence.EntityManagerFactory;
import org.springframework.beans.factory.BeanFactory;
import org.springframework.beans.factory.config.BeanPostProcessor;
import org.springframework.data.repository.core.support.RepositoryFactoryBeanSupport;
import org.springframework.orm.jpa.SharedEntityManagerCreator;

import java.util.function.Supplier;

/**
 * Adds {@link BlindIndexQueryInterceptor} to every Spring Data JPA repository, so derived queries on a property with
 * a {@code @BlindIndex} search the index. Registered by the cripta starter.
 */
public final class BlindIndexRepositoryPostProcessor implements BeanPostProcessor {
    private final BeanFactory beanFactory;

    public BlindIndexRepositoryPostProcessor(BeanFactory beanFactory) {
        this.beanFactory = beanFactory;
    }

    @Override
    public Object postProcessBeforeInitialization(Object bean, String beanName) {
        if (bean instanceof RepositoryFactoryBeanSupport<?, ?, ?> factoryBean
                && bean instanceof org.springframework.data.jpa.repository.support.JpaRepositoryFactoryBean<?, ?, ?>) {
            factoryBean.addRepositoryFactoryCustomizer(factory -> factory.addRepositoryProxyPostProcessor(
                    (proxy, info) -> {
                        BlindIndexQueryInterceptor interceptor = new BlindIndexQueryInterceptor(info, entityManager());
                        if (interceptor.isActive()) {
                            proxy.addAdvice(interceptor);
                        }
                    }));
        }
        return bean;
    }

    private Supplier<EntityManager> entityManager() {
        return new Supplier<>() {
            private volatile EntityManager shared;

            @Override
            public EntityManager get() {
                if (shared == null) {
                    shared = SharedEntityManagerCreator.createSharedEntityManager(
                            beanFactory.getBean(EntityManagerFactory.class));
                }
                return shared;
            }
        };
    }
}
