package io.github.remixpc.cripta.e2ee;

import java.net.URI;
import java.net.http.HttpRequest;
import java.security.GeneralSecurityException;
import java.time.Duration;
import java.util.UUID;
import java.util.function.Consumer;

/** Binary transport adapters. Never attach original DTOs, exceptions or envelope IDs to metrics. */
public final class SecureTransport {
    private SecureTransport() {}

    public enum Event { SENT, FORWARDED, REJECTED, DEAD_LETTER }

    @FunctionalInterface
    public interface Queue {
        void publish(byte[] body) throws Exception;
    }

    public static HttpRequest post(URI endpoint, SealedMessage message) {
        if (!"https".equalsIgnoreCase(endpoint.getScheme()) || endpoint.getHost() == null
                || endpoint.getUserInfo() != null || endpoint.getQuery() != null || endpoint.getFragment() != null) {
            throw new IllegalArgumentException("Expected a fixed HTTPS endpoint");
        }
        return HttpRequest.newBuilder(endpoint)
                .header("Content-Type", "application/octet-stream")
                .header("Cache-Control", "no-store")
                .POST(HttpRequest.BodyPublishers.ofByteArray(message.bytes())).build();
    }

    public static void send(Sender sender, UUID destination, byte[] payload, Duration ttl,
                            Queue queue, Consumer<Event> metrics) throws GeneralSecurityException {
        var message = sender.seal(payload, destination, ttl);
        publish(queue, message);
        count(metrics, Event.SENT);
    }

    public static void forward(Relay relay, byte[] body, Queue outgoing, Queue deadLetter,
                               Consumer<Event> metrics) throws GeneralSecurityException {
        SealedMessage verified;
        try {
            verified = relay.verify(body);
        } catch (GeneralSecurityException invalid) {
            count(metrics, Event.REJECTED);
            throw invalid;
        }
        try {
            publish(outgoing, verified);
            count(metrics, Event.FORWARDED);
        } catch (GeneralSecurityException failed) {
            publish(deadLetter, verified);
            count(metrics, Event.DEAD_LETTER);
        }
    }

    private static void count(Consumer<Event> metrics, Event event) {
        try {
            metrics.accept(event);
        } catch (RuntimeException ignored) {
            // Observability failures must not trigger duplicate delivery.
        }
    }

    private static void publish(Queue queue, SealedMessage message) throws GeneralSecurityException {
        try {
            queue.publish(message.bytes());
        } catch (Exception failure) {
            if (failure instanceof InterruptedException) Thread.currentThread().interrupt();
            throw new GeneralSecurityException("Encrypted delivery failed");
        }
    }
}
