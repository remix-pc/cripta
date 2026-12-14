package io.github.remixpc.cripta.quarkus.it;

import io.quarkus.test.common.QuarkusTestResource;
import io.quarkus.test.junit.QuarkusTest;
import io.restassured.http.ContentType;
import org.junit.jupiter.api.Test;

import java.util.Map;

import static io.restassured.RestAssured.given;
import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.hasSize;

/** The app, end to end over HTTP with Postgres. Runs in JVM mode, and against the native image in ClienteResourceIT. */
@QuarkusTest
@QuarkusTestResource(value = TestKeysResource.class, restrictToAnnotatedClass = false)
public class ClienteResourceTest {

    private long create(String cpf, String email, String cartao) {
        return given().contentType(ContentType.JSON)
                .body(Map.of("cpf", cpf, "email", email, "cartao", cartao, "nascimento", "1990-05-01"))
                .post("/clientes").then().statusCode(200).extract().jsonPath().getLong("id");
    }

    @Test
    void storesCiphertextAndReadsBackPlaintext() {
        long id = create("123.456.789-09", "maria@x.com", "898001");

        Map<String, Object> raw = given().get("/clientes/" + id + "/raw").then().statusCode(200).extract().jsonPath().getMap("");
        assertThat((String) raw.get("cpf")).startsWith("cripta1:").doesNotContain("123.456");
        assertThat((String) raw.get("cartao")).startsWith("cripta1d:");
        assertThat((String) raw.get("nascimento")).doesNotContain("1990");

        given().get("/clientes/" + id).then().statusCode(200)
                .body("cpf", equalTo("123.456.789-09")).body("nascimento", equalTo("1990-05-01"));
    }

    @Test
    void findsByBlindIndexAndDeterministicValue() {
        create("111", " Ana@X.com", "898002");
        given().queryParam("email", "ANA@x.com ").get("/clientes/por-email").then().statusCode(200)
                .body("$", hasSize(1)).body("[0].cpf", equalTo("111"));
        given().queryParam("cartao", "898002").get("/clientes/por-cartao").then().statusCode(200)
                .body("$", hasSize(1)).body("[0].cpf", equalTo("111"));
    }

    @Test
    void otherServicesWork() {
        given().get("/clientes/servicos").then().statusCode(200)
                .body("password", equalTo(true)).body("apiKey", equalTo(true)).body("signed", equalTo(true));
    }

    @Test
    void reindexJobRuns() throws InterruptedException {
        create("222", "bia@x.com", "898003");
        given().post("/clientes/reindex").then().statusCode(200);
        String state = "";
        for (int i = 0; i < 300 && !state.equals("done") && !state.equals("failed"); i++) {
            Thread.sleep(50);
            state = given().get("/clientes/job").then().extract().jsonPath().getString("state");
        }
        assertThat(state).isEqualTo("done");
        given().queryParam("email", "bia@x.com").get("/clientes/por-email").then().body("$", hasSize(1));
    }
}
