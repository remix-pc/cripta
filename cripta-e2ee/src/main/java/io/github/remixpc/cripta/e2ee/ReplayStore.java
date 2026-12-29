package io.github.remixpc.cripta.e2ee;

import java.util.UUID;
import javax.sql.DataSource;

/** Claim atomically, retaining entries at least through expiry. A storage error must reject delivery. */
@FunctionalInterface
public interface ReplayStore {
    boolean claim(UUID sender, UUID recipient, UUID message, long expiry) throws Exception;

    static ReplayStore jdbc(DataSource source) {
        return (sender, recipient, message, expiry) -> {
            try (var connection = source.getConnection()) {
                if (!connection.getAutoCommit()) throw new IllegalStateException("Requires independent autocommit");
                try (var insert = connection.prepareStatement(
                        "INSERT INTO cripta_replay(sender,recipient,message_id,expires) VALUES (?,?,?,?)")) {
                    insert.setString(1, sender.toString());
                    insert.setString(2, recipient.toString());
                    insert.setString(3, message.toString());
                    insert.setLong(4, expiry);
                    return insert.executeUpdate() == 1;
                }
            }
        };
    }
}
