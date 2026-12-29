package io.github.remixpc.cripta.sample;

import io.github.remixpc.cripta.CriptaException;
import io.github.remixpc.cripta.Keysets;
import io.github.remixpc.cripta.MasterKey;
import io.github.remixpc.cripta.Purpose;
import io.github.remixpc.cripta.TenantCipher;
import io.github.remixpc.cripta.spring.TenantResolver;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.boot.testcontainers.service.connection.ServiceConnection;
import org.springframework.context.annotation.Bean;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import org.testcontainers.postgresql.PostgreSQLContainer;

import java.math.BigDecimal;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/** A multi-tenant app: cripta.tenants.enabled=true and a TenantResolver bean (here a field set by the test). */
@SpringBootTest(properties = "cripta.security.strict-mode=false")
@Testcontainers
class TenantE2eTest {

    @Container
    @ServiceConnection
    static PostgreSQLContainer postgres = new PostgreSQLContainer("postgres:17-alpine");

    static final String MASTER = MasterKey.generateBase64();
    static volatile String currentTenant;

    @DynamicPropertySource
    static void config(DynamicPropertyRegistry registry) {
        registry.add("cripta.master-key", () -> MASTER);
        registry.add("cripta.tenants.enabled", () -> "true");
        registry.add("cripta.tenants.cache-ttl", () -> "0s");
        registry.add("management.endpoints.web.exposure.include", () -> "health,cripta");
        for (Purpose p : Purpose.values()) {
            String json = Keysets.toEncryptedJson(Keysets.generate(p), MasterKey.fromBase64(MASTER), p);
            registry.add(p.propertyName(), () -> json);
        }
    }

    @TestConfiguration
    static class Tenants {
        @Bean
        TenantResolver tenantResolver() {
            return () -> currentTenant;
        }
    }

    @Autowired FaturaRepository faturas;
    @Autowired TenantCipher tenantCipher;
    @Autowired JdbcTemplate jdbc;
    @Autowired io.github.remixpc.cripta.spring.rotation.CriptaEndpoint criptaEndpoint;

    private Fatura fatura(String tenant) {
        currentTenant = tenant;
        Fatura f = new Fatura();
        f.setTenant(tenant);
        f.setCobranca(new Fatura.Endereco("Rua das Flores 10", "Recife", "50000-000"));
        f.setItens(List.of(new Fatura.Item("Consultoria", new BigDecimal("1500.00"))));
        f.setObservacao("pagar até dia 10");
        return faturas.save(f);
    }

    private String raw(String column, Long id) {
        return jdbc.queryForObject("select " + column + " from fatura where id = ?", String.class, id);
    }

    @Test
    void eachTenantsRowsUseItsOwnKeyAndComplexTypesRoundTrip() {
        Long acme = fatura("acme").getId();
        Long globex = fatura("globex").getId();

        assertThat(raw("cobranca", acme)).startsWith("cripta1t:").doesNotContain("Flores", "Recife");
        assertThat(raw("itens", acme)).startsWith("cripta1t:").doesNotContain("Consultoria");
        assertThat(tenantCipher.decrypt("acme", raw("observacao", acme), "Fatura.observacao"))
                .isEqualTo("pagar até dia 10");
        assertThatThrownBy(() -> tenantCipher.decrypt("acme", raw("observacao", globex), "Fatura.observacao"))
                .isInstanceOf(CriptaException.class);

        currentTenant = "acme";
        Fatura loaded = faturas.findByTenant("acme").getFirst();
        assertThat(loaded.getCobranca().cidade()).isEqualTo("Recife");
        assertThat(loaded.getItens()).containsExactly(new Fatura.Item("Consultoria", new BigDecimal("1500.00")));
    }

    @Test
    void readingAnotherTenantsRowFailsInsteadOfLeaking() {
        Long id = fatura("acme").getId();

        currentTenant = "globex"; // a bug that forgot "where tenant = ?"
        assertThatThrownBy(() -> faturas.findById(id)).hasStackTraceContaining("wrong tenant")
                .hasStackTraceContaining("Decryption failed");
    }

    @Test
    void forgettingATenantShredsAllItsData() {
        Long id = fatura("initech").getId();

        assertThat(tenantCipher.forget("initech")).isTrue();

        currentTenant = "initech";
        assertThatThrownBy(() -> faturas.findById(id)).hasStackTraceContaining("has no key");
        assertThat(raw("observacao", id)).startsWith("cripta1t:");
    }

    @Test
    void rotatingOneTenantsKeyReencryptsOnlyItsRows() throws Exception {
        Long acme = fatura("acme-rot").getId();
        Long globex = fatura("globex-rot").getId();
        String acmeBefore = raw("observacao", acme);
        String globexBefore = raw("observacao", globex);

        assertThat(criptaEndpoint.runJob("rotate-tenant", "acme-rot").get("started")).isEqualTo(true);
        long deadline = System.currentTimeMillis() + 30_000;
        while (!java.util.Set.of("done", "failed").contains(rotation.job().state())) {
            assertThat(System.currentTimeMillis()).isLessThan(deadline);
            Thread.sleep(50);
        }

        assertThat(rotation.job().state()).isEqualTo("done");
        assertThat(raw("observacao", acme)).isNotEqualTo(acmeBefore);
        assertThat(tenantCipher.usesPrimaryKey("acme-rot", raw("observacao", acme))).isTrue();
        assertThat(tenantCipher.usesPrimaryKey("acme-rot", raw("cobranca", acme))).isTrue();
        assertThat(raw("observacao", globex)).isEqualTo(globexBefore);
        currentTenant = "acme-rot";
        assertThat(faturas.findById(acme).orElseThrow().getObservacao()).isEqualTo("pagar até dia 10");
    }

    @Autowired io.github.remixpc.cripta.spring.rotation.RotationService rotation;

    @Test
    @SuppressWarnings("unchecked")
    void rotationStatusCountsTenantValuesApart() {
        fatura("acme");

        var columns = (List<Map<String, Object>>) criptaEndpoint.status().get("columns");
        Map<String, Object> obs = columns.stream().filter(c -> "observacao".equals(c.get("column"))).findFirst()
                .orElseThrow();
        assertThat(((Number) obs.get("ownKeys")).longValue()).isPositive();
        assertThat(obs.get("onOlderKeys")).isEqualTo(0L);
        assertThat(obs.get("plaintext")).isEqualTo(0L);
        assertThat(criptaEndpoint.status().get("ownerKeys").toString()).contains("tenantKeys", "onOlderKeys=0");
    }
}
