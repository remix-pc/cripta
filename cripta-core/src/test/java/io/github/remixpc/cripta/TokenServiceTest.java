package io.github.remixpc.cripta;

import org.junit.jupiter.api.Test;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class TokenServiceTest {
    private final StaticKeyProvider keys = TestKeys.all();
    private final Instant now = Instant.parse("2026-12-13T12:00:00Z");
    private final TokenService tokens = new TokenService(keys, Clock.fixed(now, ZoneOffset.UTC));

    @Test
    void apiKeyIsStoredAsHashOnly() {
        TokenService.ApiKey key = tokens.newApiKey("crp");

        assertThat(key.token()).startsWith("crp_").hasSize(4 + 43);
        assertThat(key.hash()).doesNotContain(key.token());
        assertThat(key.toString()).doesNotContain(key.token());
        assertThat(tokens.matches(key.token(), key.hash())).isTrue();
        assertThat(tokens.matches(key.token() + "x", key.hash())).isFalse();
        assertThat(tokens.newApiKey("crp").token()).isNotEqualTo(key.token());
    }

    @Test
    void badPrefixIsRejected() {
        assertThatThrownBy(() -> tokens.newApiKey("Bad Prefix")).isInstanceOf(CriptaException.class);
    }

    @Test
    void signedValueRoundTrips() {
        String signed = tokens.sign("user:42", now.plus(Duration.ofMinutes(15)), "reset-password");

        assertThat(tokens.verify(signed, "reset-password")).isEqualTo("user:42");
    }

    @Test
    void rejectsTamperingOtherContextAndExpiry() {
        String signed = tokens.sign("user:42", now.plusSeconds(60), "reset-password");
        String[] p = signed.split("\\.");
        String otherPayload = java.util.Base64.getUrlEncoder().withoutPadding().encodeToString("user:1".getBytes());

        assertThatThrownBy(() -> tokens.verify(otherPayload + "." + p[1] + "." + p[2], "reset-password"))
                .hasMessageContaining("Invalid signature");
        assertThatThrownBy(() -> tokens.verify(p[0] + "." + (Long.parseLong(p[1]) + 9999) + "." + p[2], "reset-password"))
                .hasMessageContaining("Invalid signature");
        assertThatThrownBy(() -> tokens.verify(signed, "download")).hasMessageContaining("Invalid signature");
        assertThatThrownBy(() -> tokens.verify("garbage", "reset-password")).hasMessageContaining("Malformed");

        TokenService later = new TokenService(keys, Clock.fixed(now.plusSeconds(61), ZoneOffset.UTC));
        assertThatThrownBy(() -> later.verify(signed, "reset-password")).hasMessageContaining("expired");
    }

    @Test
    void signaturesSurviveMacRotation() {
        String signed = tokens.sign("x", now.plusSeconds(60), "c");
        StaticKeyProvider rotated = StaticKeyProvider.builder()
                .keyset(Purpose.MAC, Keysets.rotate(keys.keyset(Purpose.MAC), Purpose.MAC)).build();

        assertThat(new TokenService(rotated, Clock.fixed(now, ZoneOffset.UTC)).verify(signed, "c")).isEqualTo("x");
    }

    @Test
    void apiKeysWorkWithoutMacKeyset() {
        TokenService noMac = new TokenService(StaticKeyProvider.builder().build());

        assertThat(noMac.newApiKey("crp").token()).startsWith("crp_");
        assertThatThrownBy(() -> noMac.sign("x", now, "c")).hasMessageContaining("MAC keyset");
    }
}
