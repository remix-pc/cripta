package io.github.remixpc.cripta.kms;

import com.google.crypto.tink.Aead;
import io.github.remixpc.cripta.Keysets;
import io.github.remixpc.cripta.MasterKey;
import io.github.remixpc.cripta.Purpose;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import org.testcontainers.localstack.LocalStackContainer;
import software.amazon.awssdk.auth.credentials.AwsBasicCredentials;
import software.amazon.awssdk.auth.credentials.StaticCredentialsProvider;
import software.amazon.awssdk.regions.Region;
import software.amazon.awssdk.services.kms.KmsClient;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

@Testcontainers
class AwsKmsProviderTest {
    @Container
    static LocalStackContainer localstack = new LocalStackContainer("localstack/localstack:4.9").withServices("kms");

    static String keyUri;

    @BeforeAll
    static void createKey() {
        System.setProperty("aws.accessKeyId", localstack.getAccessKey());
        System.setProperty("aws.secretAccessKey", localstack.getSecretKey());
        System.setProperty("CRIPTA_AWS_KMS_ENDPOINT", localstack.getEndpoint().toString());
        try (KmsClient kms = KmsClient.builder().endpointOverride(localstack.getEndpoint())
                .region(Region.of(localstack.getRegion()))
                .credentialsProvider(StaticCredentialsProvider.create(
                        AwsBasicCredentials.create(localstack.getAccessKey(), localstack.getSecretKey())))
                .build()) {
            keyUri = "aws-kms://" + kms.createKey().keyMetadata().arn();
        }
    }

    @Test
    void encryptsKeysetsWithAKeyThatStaysInKms() {
        Aead master = MasterKey.fromKms(keyUri);
        String json = Keysets.toEncryptedJson(Keysets.generate(Purpose.AEAD), master, Purpose.AEAD);

        assertThat(Keysets.fromJson(json, Purpose.AEAD, MasterKey.fromKms(keyUri), false).getPrimary()).isNotNull();
    }

    @Test
    void rejectsBadUris() {
        assertThatThrownBy(() -> new AwsKmsProvider().aead("aws-kms://not-an-arn")).hasMessageContaining("Invalid");
    }
}
