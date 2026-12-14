package io.github.remixpc.cripta.spring.data.bad;

import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;

public interface ContatoRepository extends JpaRepository<Contato, Long> {
    /** A blind index only supports equality: this must fail at startup. */
    List<Contato> findByEmailContaining(String part);
}
