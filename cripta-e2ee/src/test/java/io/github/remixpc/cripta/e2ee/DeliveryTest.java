package io.github.remixpc.cripta.e2ee;

import com.google.crypto.tink.KeysetHandle;
import com.google.crypto.tink.aead.PredefinedAeadParameters;
import com.google.crypto.tink.RegistryConfiguration;
import io.github.remixpc.cripta.testing.CriptaAssertions;
import org.h2.jdbcx.JdbcDataSource;
import org.junit.jupiter.api.Test;
import java.security.GeneralSecurityException;
import java.time.*;
import java.util.UUID;
import java.util.concurrent.Executors;
import java.util.function.BiPredicate;

import static org.junit.jupiter.api.Assertions.*;

class DeliveryTest {
    final DeviceDirectory directory = new DeviceDirectory();
    final UUID source = UUID.randomUUID(), target = UUID.randomUUID(), other = UUID.randomUUID();
    final KeysetHandle signing = DeviceKeys.SIGNING.generate();
    final KeysetHandle privateKey = device(target);
    final KeysetHandle second = device(other);
    final Clock clock = Clock.fixed(Instant.now(), ZoneOffset.UTC);
    final BiPredicate<UUID, UUID> policy = (a, b) -> source.equals(a) && target.equals(b);
    final Relay relay = new Relay(directory, clock, policy);
    final Sender sender;
    final Recipient recipient;
    final String canary = "TEST-PRIVATE-88991";
    final byte[] wire;
    final JdbcDataSource db = new JdbcDataSource();

    KeysetHandle device(UUID id) throws Exception {
        var key = DeviceKeys.DECRYPTION.generate();
        directory.enroll(id, key.getPublicKeysetHandle());
        return key;
    }

    DeliveryTest() throws Exception {
        directory.enroll(source, signing.getPublicKeysetHandle());
        sender = new Sender(source, signing, directory, clock);
        db.setURL("jdbc:h2:mem:" + source + ";DB_CLOSE_DELAY=-1");
        try (var c = db.getConnection(); var statement = c.createStatement()) {
            statement.execute("CREATE TABLE cripta_replay(sender varchar(36),recipient varchar(36),"
                    + "message_id varchar(36),expires bigint,primary key(sender,recipient,message_id))");
        }
        recipient = new Recipient(target, privateKey, directory, clock, policy, ReplayStore.jdbc(db));
        wire = sender.seal(canary.getBytes(), target, Duration.ofSeconds(30)).bytes();
    }

    @Test
    void revocationAppliesToRunningRelaysAndRestarts() throws Exception {
        var live = new DeviceDirectory(db);
        assertThrows(GeneralSecurityException.class, () -> live.enroll(source, signing.getPublicKeysetHandle()));
        try (var c = db.getConnection(); var statement = c.createStatement()) {
            statement.execute("CREATE TABLE cripta_revoked(device_id varchar(36) primary key)");
        }
        live.enroll(source, signing.getPublicKeysetHandle());
        live.enroll(target, privateKey.getPublicKeysetHandle());
        var running = new Relay(live, clock, policy);
        running.verify(wire);
        new DeviceDirectory(db).revoke(source);
        assertThrows(GeneralSecurityException.class, () -> running.verify(wire));
        assertThrows(GeneralSecurityException.class,
                () -> new DeviceDirectory(db).enroll(source, signing.getPublicKeysetHandle()));
    }

    @Test
    void wrappedPrivateKeysAreBoundToDeviceAndPurpose() throws Exception {
        var master = KeysetHandle.generateNew(PredefinedAeadParameters.AES256_GCM)
                .getPrimitive(RegistryConfiguration.get(), com.google.crypto.tink.Aead.class);
        String backup = DeviceKeys.DECRYPTION.wrap(target, privateKey, master);
        var restored = DeviceKeys.DECRYPTION.unwrap(target, backup, master);
        directory.checkOwner(target, restored);
        assertThrows(GeneralSecurityException.class, () -> DeviceKeys.DECRYPTION.unwrap(other, backup, master));
        assertThrows(GeneralSecurityException.class, () -> DeviceKeys.SIGNING.unwrap(target, backup, master));
        directory.revoke(target);
        assertThrows(GeneralSecurityException.class, () -> recipient.open(wire));
        assertThrows(GeneralSecurityException.class, () -> sender.seal(new byte[1], target, Duration.ofSeconds(1)));
    }

    @Test
    void onlyRecipientGetsPlaintextOnce() throws Exception {
        var verified = relay.verify(wire);
        var queue = new java.util.ArrayList<byte[]>();
        verified.forward(queue::add);
        byte[] exposed;
        try (var clear = recipient.open(queue.getFirst())) {
            exposed = clear.reveal();
            assertArrayEquals(canary.getBytes(), exposed);
            CriptaAssertions.assertNoPlaintext(canary, wire, verified.toString(), queue.getFirst(), clear.toString());
        }
        assertArrayEquals(new byte[exposed.length], exposed);
        var failure = assertThrows(GeneralSecurityException.class, () -> recipient.open(wire));
        CriptaAssertions.assertNoPlaintext(canary, failure);
        assertThrows(AssertionError.class, () -> CriptaAssertions.assertNoPlaintext(canary, canary));
    }

    @Test
    void fieldBasedSerializerDoesNotSeePlaintextOrEndpointSecrets() throws Exception {
        var gson = new com.google.gson.Gson();
        try (var clear = recipient.open(wire)) {
            assertThrows(AssertionError.class, () -> CriptaAssertions.assertNoPlaintext(canary,
                    gson.toJson(clear.reveal())));
            assertThrows(AssertionError.class, () -> CriptaAssertions.assertNoPlaintext(canary,
                    java.util.Base64.getEncoder().encodeToString(clear.reveal())));
            assertEquals("{}", gson.toJson(clear));
            assertEquals("{}", gson.toJson(sender));
            assertEquals("{}", gson.toJson(recipient));
            assertEquals("{}", gson.toJson(directory));
            CriptaAssertions.assertNoPlaintext(canary, gson.toJson(relay.verify(wire)));
        }
    }

    @Test
    void concurrentConsumersClaimOnlyOnce() throws Exception {
        try (var pool = Executors.newFixedThreadPool(2)) {
            java.util.concurrent.Callable<Integer> receive = () -> {
                try (var result = recipient.open(wire)) { return 1; }
                catch (GeneralSecurityException rejected) { return 0; }
            };
            var first = pool.submit(receive);
            var last = pool.submit(receive);
            assertEquals(1, first.get() + last.get());
        }
    }

    @Test
    void identityValidityAndStorageFailuresReject() throws Exception {
        var wrong = new Recipient(other, second, directory, clock, policy, ReplayStore.jdbc(db));
        assertThrows(GeneralSecurityException.class, () -> wrong.open(wire));
        assertThrows(GeneralSecurityException.class, () -> directory.enroll(UUID.randomUUID(), signing));
        assertThrows(GeneralSecurityException.class, () -> new Relay(directory, clock, (a,b) -> false).verify(wire));
        assertThrows(GeneralSecurityException.class, () ->
                new Relay(directory, Clock.offset(clock, Duration.ofSeconds(30)), policy).verify(wire));
        var offline = new Recipient(target, privateKey, directory, clock, policy,
                (a,b,c,d) -> { throw new IllegalStateException(canary); });
        CriptaAssertions.assertNoPlaintext(canary, assertThrows(GeneralSecurityException.class, () -> offline.open(wire)));
        directory.revoke(source);
        assertThrows(GeneralSecurityException.class, () -> recipient.open(wire));
        assertThrows(GeneralSecurityException.class, () -> directory.enroll(source, signing.getPublicKeysetHandle()));
    }

    @Test
    void transportRejectsPlaintextBeforeRoutingAndOnlyDeadLettersVerifiedBytes() throws Exception {
        var events = new java.util.ArrayList<SecureTransport.Event>();
        var queue = new java.util.ArrayList<byte[]>();
        var dlq = new java.util.ArrayList<byte[]>();
        SecureTransport.send(sender, target, canary.getBytes(), Duration.ofMinutes(1), queue::add, events::add);
        assertThrows(GeneralSecurityException.class, () -> SecureTransport.forward(relay, canary.getBytes(),
                queue::add, dlq::add, events::add));
        assertTrue(dlq.isEmpty());
        SecureTransport.forward(relay, queue.getFirst(), body -> { throw new Exception(canary); },
                dlq::add, events::add);
        assertArrayEquals(queue.getFirst(), dlq.getFirst());
        var message = relay.verify(dlq.getFirst());
        var request = SecureTransport.post(java.net.URI.create("https://example.org/messages"), message);
        var subscriber = java.net.http.HttpResponse.BodySubscribers.ofByteArray();
        request.bodyPublisher().orElseThrow().subscribe(new java.util.concurrent.Flow.Subscriber<java.nio.ByteBuffer>() {
            public void onSubscribe(java.util.concurrent.Flow.Subscription s) { subscriber.onSubscribe(s); }
            public void onNext(java.nio.ByteBuffer b) { subscriber.onNext(java.util.List.of(b)); }
            public void onError(Throwable e) { subscriber.onError(e); }
            public void onComplete() { subscriber.onComplete(); }
        });
        var posted = subscriber.getBody().toCompletableFuture().get(2, java.util.concurrent.TimeUnit.SECONDS);
        assertArrayEquals(dlq.getFirst(), posted);
        CriptaAssertions.assertNoPlaintext(canary, posted, request.headers().toString(), events.toString());
        assertThrows(IllegalArgumentException.class, () ->
                SecureTransport.post(java.net.URI.create("http://example.org"), message));
    }

    @Test
    void rejectsUnprotectedOrModifiedTraffic() {
        assertThrows(GeneralSecurityException.class, () -> relay.verify(canary.getBytes()));
        for (int index : new int[]{0, 4, 30, 55, 68, 80, wire.length - 1}) {
            var changed = wire.clone();
            changed[index] ^= 1;
            assertThrows(GeneralSecurityException.class, () -> recipient.open(changed));
        }
    }
}
