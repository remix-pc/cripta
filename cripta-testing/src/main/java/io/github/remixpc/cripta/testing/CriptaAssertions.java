package io.github.remixpc.cripta.testing;

import java.io.PrintWriter;
import java.io.StringWriter;
import java.nio.charset.StandardCharsets;

public final class CriptaAssertions {
    private CriptaAssertions() {}

    public static void assertNoPlaintext(String canary, Object... captures) {
        if (canary == null || canary.isEmpty() || captures.length == 0) throw new IllegalArgumentException();
        byte[] utf8 = canary.getBytes(StandardCharsets.UTF_8);
        String base64 = java.util.Base64.getEncoder().withoutPadding().encodeToString(utf8);
        String url = java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(utf8);
        String hex = java.util.HexFormat.of().formatHex(utf8);
        String array = java.util.Arrays.toString(utf8).replace(" ", "");
        for (int i = 0; i < captures.length; i++) {
            String text = switch (captures[i]) {
                case byte[] bytes -> new String(bytes, StandardCharsets.UTF_8);
                case CharSequence chars -> chars.toString();
                case Throwable failure -> {
                    var trace = new StringWriter();
                    failure.printStackTrace(new PrintWriter(trace));
                    yield trace.toString();
                }
                default -> throw new IllegalArgumentException("Expected text, bytes or exception");
            };
            if (text.contains(canary) || text.contains(base64) || text.contains(url) || text.contains(hex)
                    || text.contains(hex.toUpperCase(java.util.Locale.ROOT))
                    || text.replace(" ", "").contains(array)) {
                throw new AssertionError("Sensitive marker detected in capture " + i);
            }
        }
    }
}
