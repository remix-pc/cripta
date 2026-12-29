# End-to-end delivery (experimental)

Use `cripta-e2ee` for a single authorized sender and recipient per message. Its dependencies are Tink and `cripta-envelope`. It needs no ORM, password hashing or migration service. Use `io.github.remix-pc:cripta-e2ee:2.0.0`. The experimental wire format remains at version 1 and has no independent audit. See [setup](getting-started.md) and [migration](migration.md).

## Provisioning

Generate a different key pair and random UUID per device and purpose. Keep the signing key at the sender and the decryption key at the recipient. Only provision authenticated public keys to the other participants. The following lines describe separate machines.

```java
// Sender only
var signing = DeviceKeys.SIGNING.generate();
// Recipient only
var decryption = DeviceKeys.DECRYPTION.generate();

// Each participant builds its own directory from trusted public keys.
var devices = new DeviceDirectory();
devices.enroll(senderId, signingPublic);
devices.enroll(recipientId, decryptionPublic);
```

Export each public handle using `key.getPublicKeysetHandle()`. Authenticate the association between the key and the device independently of the relay. A directory controlled by the relay could substitute its own keys. To persist a private key use `DeviceKeys.DECRYPTION.wrap(recipientId, decryption, master)` and `unwrap` with a device-specific Tink Aead, for example a KMS-backed key. Use SIGNING for the other key. Store only the wrapped value. Deny the relay all access to unwrap operations and private keys.

To rotate, enroll a fresh UUID and public key, update the allowed route and retire the old device with `devices.revoke(oldId)`. The default directory is in memory. For persistent checks use new DeviceDirectory(dataSource) on every node with a shared trusted autocommit database and the cripta_revoked table below. Give relays read-only access. Check failures reject delivery. Repopulate public keys from your authenticated registry on startup. Revoking a compromised device cannot make previously delivered ciphertext inaccessible to someone holding its private key. There is no forward secrecy or group protocol.

## Delivery

```java
var clock = Clock.systemUTC();
BiPredicate<UUID, UUID> route = (a, b) -> senderId.equals(a) && recipientId.equals(b);

// Sender process. Serialize the entire DTO locally, including future fields.
var sender = new Sender(senderId, signing, devices, clock);
var sealed = sender.seal(bytes, recipientId, Duration.ofMinutes(5));
var request = SecureTransport.post(URI.create("https://relay.example/messages"), sealed);

// Relay process. Never bind the body to a business DTO.
var relay = new Relay(devices, clock, route);
SecureTransport.forward(relay, incomingBytes, outgoing, deadLetter, metrics);

// Recipient process
var recipient = new Recipient(recipientId, decryption, devices, clock, route, ReplayStore.jdbc(dataSource));
try (var payload = recipient.open(deliveredBytes)) {
    consume(payload.reveal());
}
```

Use a dedicated route and keys per trust domain. Require HTTPS and authenticated broker connections. Enforce body limits before buffering. Only use fixed paths, opaque routing IDs and non-sensitive headers. Disable body logging, error echoing, heap capture and tracing of local plaintext. Closing the wrapper overwrites its byte array. It cannot clear strings, copies made by the caller or heap snapshots.

For Kafka, use a byte-array serializer and a queue callback such as `body -> producer.send(new ProducerRecord<>(topic, body)).get()`. For RabbitMQ, publish the bytes directly with publisher confirms. A callback must report delivery failures synchronously. A failed delivery goes to the encrypted dead-letter queue. Invalid input is rejected before either callback. Keep automatic broker retries and dead-lettering away from untrusted raw ingress. The metrics callback receives only an event enum. BrokerDeliveryTest starts Apache Kafka and RabbitMQ via Testcontainers. It reads Kafka records, checks RabbitMQ publisher confirms, exercises broker rejection and inspects the encrypted failure queues and broker logs. Run `./mvnw -pl cripta-e2ee -am test` with Docker. These throwaway brokers use local plaintext transports for synthetic data only. HTTP tests inspect the JDK request body publisher.

### Replay protection

Install this table once in a shared database with independent autocommit connections.

```sql
CREATE TABLE cripta_revoked (device_id VARCHAR(36) PRIMARY KEY);
CREATE TABLE cripta_replay (
    sender VARCHAR(36) NOT NULL,
    recipient VARCHAR(36) NOT NULL,
    message_id VARCHAR(36) NOT NULL,
    expires BIGINT NOT NULL,
    PRIMARY KEY (sender, recipient, message_id)
);
```

Claims survive application restarts. Remove expired rows only after every recipient clock has passed the expiry plus a safety margin. Use synchronized clocks and a trusted database. A database rollback can undo a claim. A successful claim precedes business processing, so a crash may lose delivery. Use a transactional inbox for recoverable processing. Message IDs do not deduplicate newly sealed business retries.

### Spring Boot (strict by default)

```yaml
cripta:
  security:
    strict-mode: true
  e2ee:
    role: relay
```

Supply exactly one matching Spring bean (`Sender`, `Relay` or `Recipient`) in that process. Strict mode disables the starter's field encryption configuration, automatic decryption, search, migration and deterministic encryption. It rejects conflicting field keys and legacy JSON settings. It cannot intercept arbitrary application code, unmanaged serializers or credentials provisioned outside the starter. Enforce the binary transport boundary on every endpoint. Explicitly setting `cripta.security.strict-mode=false` enables field encryption for trusted database applications. A relay must receive public keys via its directory. Raw Tink keyset beans, signing and decryption primitives are rejected on relays.

### Wire format

Version 1 uses big-endian magic 0x43525001, sender, recipient and message UUIDs, issued and expiry times (64-bit epoch seconds), a 32-bit ciphertext length, Tink hybrid ciphertext and a Tink signature over all preceding bytes. The fixed header through expiry is also the encryption context. DeviceKeys generates HPKE X25519 HKDF-SHA256 AES-128-GCM and Ed25519 keys. Messages are limited to 8 MiB of input and 1 second to 24 hours of validity. IDs, timing, sizes and traffic patterns are visible. Parsing only checks framing. HTTP publishing and forwarding require a SealedMessage from Sender.seal or Relay.verify. Verify immediately before each handoff and always open through Recipient. Do not publish raw parser output via third-party transports. Never treat a signature as proof that a malicious sender actually encrypted its input.

### Regression checks

Add `cripta-testing` in test scope. Pass a unique synthetic canary and actual captured strings, byte arrays or exceptions to `CriptaAssertions.assertNoPlaintext`. It checks literal values, common Base64 and hex encodings and simple JSON byte arrays. It cannot detect all transformations, fragments or compression. Include log appenders, traces, cache entries, SQL values, broker records and error responses in application tests. CI runs the module tests with Maven verify.
