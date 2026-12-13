package io.github.remixpc.cripta;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.RandomAccessFile;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.Random;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class StreamCipherTest {
    private final StreamCipher cipher = new StreamCipher(TestKeys.all());

    @Test
    void encryptsLargeFileInStreamingFashion(@TempDir Path dir) throws Exception {
        Path plain = dir.resolve("exame.pdf");
        Random random = new Random(42);
        byte[] chunk = new byte[1 << 20];
        try (OutputStream out = Files.newOutputStream(plain)) {
            for (int i = 0; i < 50; i++) {
                random.nextBytes(chunk);
                out.write(chunk);
            }
        }
        Path enc = dir.resolve("exame.pdf.cripta");
        Path back = dir.resolve("exame-back.pdf");

        cipher.encryptFile(plain, enc, "exames/123");
        cipher.decryptFile(enc, back, "exames/123");

        assertThat(Files.size(enc)).isGreaterThan(Files.size(plain));
        assertThat(sha256(back)).isEqualTo(sha256(plain));
    }

    @Test
    void tamperedFileFailsAndLeavesNoPlaintext(@TempDir Path dir) throws Exception {
        Path plain = dir.resolve("a.txt");
        Files.writeString(plain, "dados sensíveis ".repeat(2000));
        Path enc = dir.resolve("a.cripta");
        cipher.encryptFile(plain, enc, "ctx");
        try (RandomAccessFile f = new RandomAccessFile(enc.toFile(), "rw")) {
            f.seek(5000);
            int b = f.read();
            f.seek(5000);
            f.write(b ^ 1);
        }
        Path out = dir.resolve("out.txt");

        assertThatThrownBy(() -> cipher.decryptFile(enc, out, "ctx")).isInstanceOf(IOException.class);
        assertThat(out).doesNotExist();
        try (var files = Files.list(dir)) {
            assertThat(files.filter(p -> p.getFileName().toString().endsWith(".tmp"))).isEmpty();
        }
    }

    @Test
    void wrongContextFails(@TempDir Path dir) throws Exception {
        Path plain = dir.resolve("a.txt");
        Files.writeString(plain, "x");
        Path enc = dir.resolve("a.cripta");
        cipher.encryptFile(plain, enc, "ctx-a");

        assertThatThrownBy(() -> cipher.decryptFile(enc, dir.resolve("o"), "ctx-b")).isInstanceOf(IOException.class);
    }

    private static String sha256(Path p) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        try (InputStream in = Files.newInputStream(p)) {
            byte[] buf = new byte[8192];
            for (int n; (n = in.read(buf)) > 0; ) {
                md.update(buf, 0, n);
            }
        }
        return java.util.HexFormat.of().formatHex(md.digest());
    }
}
