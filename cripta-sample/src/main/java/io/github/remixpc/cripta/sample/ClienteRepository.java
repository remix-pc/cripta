package io.github.remixpc.cripta.sample;

import io.github.remixpc.cripta.hibernate.BlindIndexes;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.Optional;

public interface ClienteRepository extends JpaRepository<Cliente, Long> {
    Optional<Cliente> findByEmailBidx(String emailBidx);

    Optional<Cliente> findByCartaoSus(String cartaoSus);

    /** Case-insensitive lookup by e-mail through the blind index. */
    default Optional<Cliente> findByEmail(String email) {
        return findByEmailBidx(BlindIndexes.of(Cliente.class, "emailBidx", email));
    }
}
