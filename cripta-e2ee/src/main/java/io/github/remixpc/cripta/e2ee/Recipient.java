package io.github.remixpc.cripta.e2ee;

import com.google.crypto.tink.HybridDecrypt;
import com.google.crypto.tink.KeysetHandle;
import com.google.crypto.tink.RegistryConfiguration;
import java.security.GeneralSecurityException;
import java.time.Clock;
import java.util.Arrays;
import java.util.UUID;
import java.util.function.BiPredicate;

public final class Recipient {
    private final transient UUID id;
    private final transient HybridDecrypt decrypt;
    private final transient Relay verifier;
    private final transient ReplayStore replay;

    public Recipient(UUID id, KeysetHandle privateKey, DeviceDirectory devices, Clock clock,
                     BiPredicate<UUID, UUID> allowed, ReplayStore replay) throws GeneralSecurityException {
        devices.checkOwner(id, privateKey);
        this.id = id;
        this.replay = replay;
        verifier = new Relay(devices, clock, allowed);
        decrypt = privateKey.getPrimitive(RegistryConfiguration.get(), HybridDecrypt.class);
    }

    public Sensitive<byte[]> open(byte[] wire) throws GeneralSecurityException {
        var envelope = verifier.verify(wire).envelope();
        if (!id.equals(envelope.recipient())) throw new GeneralSecurityException("Envelope rejected");
        byte[] plain = null;
        try {
            plain = decrypt.decrypt(envelope.ciphertext(), envelope.context());
            if (replay.claim(envelope.sender(), id, envelope.id(), envelope.expiry())) {
                return new Sensitive<>(plain, bytes -> Arrays.fill(bytes, (byte) 0));
            }
        } catch (Exception ignored) {
            // Do not propagate provider or storage errors to the caller.
        }
        if (plain != null) Arrays.fill(plain, (byte) 0);
        throw new GeneralSecurityException("Envelope rejected");
    }
}
