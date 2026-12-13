package io.github.remixpc.cripta.kms;

import io.github.remixpc.cripta.KmsProvider;
import org.junit.jupiter.api.Test;

import java.util.ServiceLoader;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/** There is no Cloud KMS emulator; this checks discovery and URI validation only. */
class GcpKmsProviderTest {
    @Test
    void isDiscoveredForGcpUris() {
        assertThat(ServiceLoader.load(KmsProvider.class)).anyMatch(p -> p.supports("gcp-kms://projects/p/locations/l/keyRings/r/cryptoKeys/k"));
        assertThat(new GcpKmsProvider().supports("aws-kms://x")).isFalse();
    }

    @Test
    void rejectsBadUris() {
        assertThatThrownBy(() -> new GcpKmsProvider().aead("gcp-kms://projects/p")).hasMessageContaining("Invalid");
    }
}
