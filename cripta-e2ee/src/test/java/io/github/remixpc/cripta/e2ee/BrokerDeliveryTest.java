package io.github.remixpc.cripta.e2ee;

import com.rabbitmq.client.Channel;
import com.rabbitmq.client.ConnectionFactory;
import org.apache.kafka.clients.admin.Admin;
import org.apache.kafka.clients.admin.NewTopic;
import org.apache.kafka.clients.consumer.KafkaConsumer;
import org.apache.kafka.clients.producer.KafkaProducer;
import org.apache.kafka.clients.producer.ProducerRecord;
import org.apache.kafka.common.TopicPartition;
import org.apache.kafka.common.serialization.ByteArrayDeserializer;
import org.apache.kafka.common.serialization.ByteArraySerializer;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.testcontainers.kafka.KafkaContainer;
import org.testcontainers.rabbitmq.RabbitMQContainer;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.time.Clock;
import java.time.Duration;
import java.util.*;
import java.util.concurrent.TimeUnit;

import static io.github.remixpc.cripta.testing.CriptaAssertions.assertNoPlaintext;
import static org.junit.jupiter.api.Assertions.*;

class BrokerDeliveryTest {
    private static final String CANARY = "BROKER_PRIVATE_72a4e94b";

    @Test
    @Timeout(240)
    void kafkaToRabbitWithEncryptedDeadLetters() throws Exception {
        try (var kafka = new KafkaContainer("apache/kafka:3.9.1");
             var rabbit = new RabbitMQContainer("rabbitmq:4.1-alpine")
                     .withAdminUser("delivery").withAdminPassword(UUID.randomUUID().toString())) {
            kafka.start();
            rabbit.start();
            var factory = new ConnectionFactory();
            factory.setHost(rabbit.getHost());
            factory.setPort(rabbit.getAmqpPort());
            factory.setUsername(rabbit.getAdminUsername());
            factory.setPassword(rabbit.getAdminPassword());
            Map<String, Object> bootstrap = Map.of("bootstrap.servers", kafka.getBootstrapServers());
            try (var admin = Admin.create(bootstrap);
                 var producer = new KafkaProducer<>(bootstrap, new ByteArraySerializer(), new ByteArraySerializer());
                 var consumer = new KafkaConsumer<>(bootstrap, new ByteArrayDeserializer(), new ByteArrayDeserializer());
                 var connection = factory.newConnection();
                 var channel = connection.createChannel()) {
                admin.createTopics(List.of(new NewTopic("inbox", 1, (short) 1),
                        new NewTopic("failed", 1, (short) 1))).all().get(30, TimeUnit.SECONDS);
                channel.confirmSelect();
                channel.queueDeclare("outbox", false, true, false, null);
                channel.queueDeclare("failed", false, true, false, null);
                deliver(producer, consumer, channel);
            }
            assertNoPlaintext(CANARY, kafka.getLogs(), rabbit.getLogs());
        }
    }

    private void deliver(KafkaProducer<byte[], byte[]> producer, KafkaConsumer<byte[], byte[]> consumer,
                         Channel channel) throws Exception {
        var senderId = UUID.randomUUID();
        var recipientId = UUID.randomUUID();
        var signing = DeviceKeys.SIGNING.generate();
        var key = DeviceKeys.DECRYPTION.generate();
        var directory = new DeviceDirectory();
        directory.enroll(senderId, signing.getPublicKeysetHandle());
        directory.enroll(recipientId, key.getPublicKeysetHandle());
        var clock = Clock.systemUTC();
        var sender = new Sender(senderId, signing, directory, clock);
        java.util.function.BiPredicate<UUID, UUID> route = (a,b) -> senderId.equals(a) && recipientId.equals(b);
        var relay = new Relay(directory, clock, route);
        var claimed = new HashSet<UUID>();
        var recipient = new Recipient(recipientId, key, directory, clock, route, (a,b,id,t) -> claimed.add(id));
        byte[] plain = CANARY.getBytes(StandardCharsets.UTF_8);
        var events = new ArrayList<SecureTransport.Event>();
        SecureTransport.Queue outgoing = bytes -> publish(channel, "outbox", bytes);
        SecureTransport.Queue failed = bytes -> publish(channel, "failed", bytes);
        // A missing exchange causes RabbitMQ to close just this publisher channel.
        SecureTransport.Queue unavailable = bytes -> {
            try (var rejected = channel.getConnection().createChannel()) {
                rejected.confirmSelect();
                rejected.basicPublish("missing-exchange", "delivery", null, bytes);
                rejected.waitForConfirmsOrDie(10000);
            }
        };
        SecureTransport.send(sender, recipientId, plain, Duration.ofMinutes(2),
                bytes -> producer.send(new ProducerRecord<>("inbox", bytes)).get(30, TimeUnit.SECONDS), events::add);
        var incoming = read(consumer, "inbox");
        SecureTransport.forward(relay, incoming, outgoing, failed, events::add);
        var delivered = receive(channel, "outbox");
        assertArrayEquals(incoming, delivered);
        SecureTransport.forward(relay, delivered, unavailable, failed, events::add);
        var retry = receive(channel, "failed");
        assertArrayEquals(incoming, retry);
        SecureTransport.forward(relay, retry, unavailable,
                bytes -> producer.send(new ProducerRecord<>("failed", bytes)).get(30, TimeUnit.SECONDS), events::add);
        var last = read(consumer, "failed");
        assertArrayEquals(incoming, last);
        assertThrows(GeneralSecurityException.class,
                () -> SecureTransport.forward(relay, plain, outgoing, failed, events::add));
        assertEquals(List.of(SecureTransport.Event.SENT, SecureTransport.Event.FORWARDED,
                SecureTransport.Event.DEAD_LETTER, SecureTransport.Event.DEAD_LETTER,
                SecureTransport.Event.REJECTED), events);
        assertEquals(0, channel.messageCount("outbox"));
        assertEquals(0, channel.messageCount("failed"));
        assertNoPlaintext(CANARY, incoming, delivered, retry, last, events.toString());
        try (var clear = recipient.open(delivered)) {
            assertArrayEquals(plain, clear.reveal());
        }
        assertThrows(GeneralSecurityException.class, () -> recipient.open(last));
    }

    private static void publish(Channel channel, String queue, byte[] body) throws Exception {
        channel.basicPublish("", queue, null, body);
        channel.waitForConfirmsOrDie(10000);
    }

    private static byte[] receive(Channel channel, String queue) throws Exception {
        var result = channel.basicGet(queue, true);
        assertNotNull(result);
        assertNoPlaintext(CANARY, result.getProps().toString(), result.getEnvelope().toString());
        return result.getBody();
    }

    private static byte[] read(KafkaConsumer<byte[], byte[]> consumer, String name) {
        var partition = new TopicPartition(name, 0);
        consumer.assign(List.of(partition));
        consumer.seek(partition, 0);
        var records = consumer.poll(Duration.ofSeconds(30));
        assertEquals(1, records.count());
        var record = records.iterator().next();
        assertNull(record.key());
        assertFalse(record.headers().iterator().hasNext());
        return record.value();
    }
}
