package io.github.remixpc.cripta.e2ee;

import io.github.remixpc.cripta.envelope.EncryptedEnvelope;
import java.util.function.Consumer;

/** A message sealed locally or verified against the configured device directory and routing policy. */
public final class SealedMessage {
    private final EncryptedEnvelope envelope;

    SealedMessage(EncryptedEnvelope envelope) {
        this.envelope = envelope;
    }

    EncryptedEnvelope envelope() { return envelope; }

    public byte[] bytes() { return envelope.bytes(); }

    public void forward(Consumer<byte[]> transport) { transport.accept(bytes()); }

    @Override
    public String toString() { return "SealedMessage[REDACTED]"; }
}
