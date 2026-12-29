package io.github.remixpc.cripta.e2ee;

import com.google.crypto.tink.PublicKeyVerify;
import com.google.crypto.tink.RegistryConfiguration;
import io.github.remixpc.cripta.envelope.EncryptedEnvelope;
import java.security.GeneralSecurityException;
import java.time.Clock;
import java.time.Duration;
import java.util.UUID;
import java.util.function.BiPredicate;

/** Only public keys. Recheck the route on every hop, including at the recipient. */
public final class Relay {
    static final Duration MAX_TTL = Duration.ofDays(1);
    private final transient DeviceDirectory devices;
    private final transient Clock clock;
    private final transient BiPredicate<UUID, UUID> allowed;

    public Relay(DeviceDirectory devices, Clock clock, BiPredicate<UUID, UUID> allowed) {
        this.devices = devices;
        this.clock = clock;
        this.allowed = allowed;
    }

    public SealedMessage verify(byte[] wire) throws GeneralSecurityException {
        try {
            var message = EncryptedEnvelope.parse(wire);
            var verifier = devices.require(message.sender()).getPrimitive(RegistryConfiguration.get(), PublicKeyVerify.class);
            verifier.verify(message.signature(), message.signedBytes());
            devices.require(message.recipient());
            long now = clock.instant().getEpochSecond();
            if (message.issued() <= now && message.expiry() > now
                    && message.issued() >= now - MAX_TTL.toSeconds()
                    && message.expiry() <= message.issued() + MAX_TTL.toSeconds()
                    && allowed.test(message.sender(), message.recipient())) return new SealedMessage(message);
        } catch (GeneralSecurityException | RuntimeException ignored) {
            // One public error, without parser or provider details.
        }
        throw new GeneralSecurityException("Envelope rejected");
    }
}
