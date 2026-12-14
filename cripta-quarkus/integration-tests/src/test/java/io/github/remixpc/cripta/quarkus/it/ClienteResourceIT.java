package io.github.remixpc.cripta.quarkus.it;

import io.quarkus.test.junit.QuarkusIntegrationTest;

/** The same tests against the packaged app: the native image when built with -Dnative. */
@QuarkusIntegrationTest
public class ClienteResourceIT extends ClienteResourceTest {
}
