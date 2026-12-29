package io.github.remixpc.cripta.e2ee;

import com.google.crypto.tink.HybridEncrypt;
import com.google.crypto.tink.KeysetHandle;
import com.google.crypto.tink.PublicKeySign;
import com.google.crypto.tink.RegistryConfiguration;
import io.github.remixpc.cripta.envelope.EncryptedEnvelope;
import java.nio.ByteBuffer;
import java.security.GeneralSecurityException;
import java.time.Clock;
import java.time.Duration;
import java.util.UUID;

public final class Sender {
    private final transient UUID id;
    private final transient PublicKeySign signer;
    private final transient DeviceDirectory devices;
    private final transient Clock clock;

    public Sender(UUID id, KeysetHandle signingKey, DeviceDirectory devices, Clock clock)
            throws GeneralSecurityException {
        devices.checkOwner(id, signingKey);
        this.id = id;
        this.devices = devices;
        this.clock = clock;
        signer = signingKey.getPrimitive(RegistryConfiguration.get(), PublicKeySign.class);
    }

    public SealedMessage seal(byte[] payload, UUID recipient, Duration ttl) throws GeneralSecurityException {
        if (ttl.getSeconds() < 1 || ttl.compareTo(Relay.MAX_TTL) > 0
                || payload.length > EncryptedEnvelope.MAX_PAYLOAD) {
            throw new IllegalArgumentException("Invalid payload size or lifetime");
        }
        devices.require(id);
        var encrypt = devices.require(recipient).getPrimitive(RegistryConfiguration.get(), HybridEncrypt.class);
        var now = clock.instant();
        byte[] context = EncryptedEnvelope.header(id, recipient, UUID.randomUUID(), now, now.plus(ttl));
        byte[] encrypted = encrypt.encrypt(payload, context);
        byte[] signed = ByteBuffer.allocate(context.length + 4 + encrypted.length)
                .put(context).putInt(encrypted.length).put(encrypted).array();
        byte[] signature = signer.sign(signed);
        return new SealedMessage(EncryptedEnvelope.parse(ByteBuffer.allocate(signed.length + signature.length)
                .put(signed).put(signature).array()));
    }
}
