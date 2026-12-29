package io.github.remixpc.cripta.envelope;

import java.nio.ByteBuffer;
import java.time.Instant;
import java.util.UUID;
import java.util.Arrays;

/** Bounded binary framing only. Sender identity and expiry are untrusted until verified. */
public final class EncryptedEnvelope {
    public static final int MAX_PAYLOAD = 8 * 1024 * 1024;
    private static final int MAGIC = 0x43525001;
    private static final int HEADER = 4 + 3 * 16 + 2 * 8;
    private final byte[] wire;
    private final int signedLength;

    private EncryptedEnvelope(byte[] wire, int signedLength) {
        this.wire = wire;
        this.signedLength = signedLength;
    }

    public static byte[] header(UUID sender, UUID recipient, UUID id, Instant issued, Instant expiry) {
        ByteBuffer b = ByteBuffer.allocate(HEADER).putInt(MAGIC);
        for (UUID value : new UUID[]{sender, recipient, id}) {
            b.putLong(value.getMostSignificantBits()).putLong(value.getLeastSignificantBits());
        }
        return b.putLong(issued.getEpochSecond()).putLong(expiry.getEpochSecond()).array();
    }

    public static EncryptedEnvelope parse(byte[] bytes) {
        if (bytes.length < HEADER + 4 || bytes.length > MAX_PAYLOAD + 2048) throw invalid();
        ByteBuffer b = ByteBuffer.wrap(bytes.clone());
        if (b.getInt() != MAGIC) throw invalid();
        int length = b.getInt(HEADER);
        if (length < 1 || length > MAX_PAYLOAD + 1024) throw invalid();
        int end = HEADER + 4 + length;
        if (bytes.length <= end || bytes.length > end + 512) throw invalid();
        return new EncryptedEnvelope(b.array(), end);
    }

    private static IllegalArgumentException invalid() {
        return new IllegalArgumentException("Invalid encrypted envelope");
    }

    private UUID uuid(int index) {
        var b = ByteBuffer.wrap(wire).position(4 + index * 16);
        return new UUID(b.getLong(), b.getLong());
    }

    public UUID sender() { return uuid(0); }
    public UUID recipient() { return uuid(1); }
    public UUID id() { return uuid(2); }
    public long issued() { return ByteBuffer.wrap(wire).getLong(HEADER - 16); }
    public long expiry() { return ByteBuffer.wrap(wire).getLong(HEADER - 8); }
    public byte[] context() { return Arrays.copyOf(wire, HEADER); }
    public byte[] ciphertext() { return Arrays.copyOfRange(wire, HEADER + 4, signedLength); }
    public byte[] signedBytes() { return Arrays.copyOf(wire, signedLength); }
    public byte[] signature() { return Arrays.copyOfRange(wire, signedLength, wire.length); }
    public byte[] bytes() { return wire.clone(); }

    @Override
    public String toString() { return "EncryptedEnvelope[REDACTED]"; }
}
