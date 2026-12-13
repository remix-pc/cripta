package io.github.remixpc.cripta;

import com.google.crypto.tink.StreamingAead;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.security.GeneralSecurityException;

/**
 * Encrypts files and large payloads as a stream (AES-256-GCM-HKDF in 4 KB segments via Tink), so memory use stays
 * flat whatever the size. Every segment is authenticated: truncation and tampering are detected while reading.
 *
 * <p>Format: one version byte {@code 0x01}, then the Tink stream.
 */
public final class StreamCipher {
    static final int VERSION = 0x01;

    private final StreamingAead streamingAead;

    public StreamCipher(KeyProvider keys) {
        this.streamingAead = Primitives.get(keys, Purpose.STREAMING, StreamingAead.class);
    }

    /** Wraps {@code out}: what you write is encrypted. Close the returned stream to finish the ciphertext. */
    public OutputStream encrypting(OutputStream out, String context) throws IOException {
        out.write(VERSION);
        try {
            return streamingAead.newEncryptingStream(out, Primitives.associatedData("stream", context));
        } catch (GeneralSecurityException e) {
            throw new CriptaException("Could not start encryption for context '" + context + "'", e);
        }
    }

    /** Wraps {@code in}: what you read is decrypted. Reading fails with an IOException if the data was tampered. */
    public InputStream decrypting(InputStream in, String context) throws IOException {
        int version = in.read();
        if (version != VERSION) {
            throw new CriptaException("Stream for context '" + context + "' is not in cripta stream format");
        }
        try {
            return streamingAead.newDecryptingStream(in, Primitives.associatedData("stream", context));
        } catch (GeneralSecurityException e) {
            throw new CriptaException("Could not start decryption for context '" + context + "'", e);
        }
    }

    /** Encrypts {@code source} into {@code target} (overwritten). */
    public void encryptFile(Path source, Path target, String context) throws IOException {
        Path tmp = Files.createTempFile(target.toAbsolutePath().getParent(), ".cripta", ".tmp");
        try (InputStream in = Files.newInputStream(source);
             OutputStream raw = Files.newOutputStream(tmp);
             OutputStream out = encrypting(raw, context)) {
            in.transferTo(out);
        } catch (IOException | RuntimeException e) {
            Files.deleteIfExists(tmp);
            throw e;
        }
        Files.move(tmp, target, StandardCopyOption.REPLACE_EXISTING);
    }

    /**
     * Decrypts {@code source} into {@code target} (overwritten). Writes to a temporary file first, so a tampered
     * source never leaves partial plaintext behind.
     */
    public void decryptFile(Path source, Path target, String context) throws IOException {
        Path tmp = Files.createTempFile(target.toAbsolutePath().getParent(), ".cripta", ".tmp");
        try (InputStream raw = Files.newInputStream(source);
             InputStream in = decrypting(raw, context);
             OutputStream out = Files.newOutputStream(tmp)) {
            in.transferTo(out);
        } catch (IOException | RuntimeException e) {
            Files.deleteIfExists(tmp);
            throw e;
        }
        Files.move(tmp, target, StandardCopyOption.REPLACE_EXISTING);
    }

    @Override
    public String toString() {
        return "StreamCipher[AES256_GCM_HKDF_4KB]";
    }
}
