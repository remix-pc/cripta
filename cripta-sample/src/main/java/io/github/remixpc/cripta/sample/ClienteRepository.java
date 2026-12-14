package io.github.remixpc.cripta.sample;

import org.springframework.data.domain.Sort;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.Collection;
import java.util.List;
import java.util.Optional;

public interface ClienteRepository extends JpaRepository<Cliente, Long> {
    /** email is encrypted; cripta runs this on emailBidx (case-insensitive, LOWER_TRIM). */
    Optional<Cliente> findByEmail(String email);

    List<Cliente> findByEmailIn(Collection<String> emails, Sort sort);

    boolean existsByEmail(String email);

    long countByEmailAndNome(String email, String nome);

    List<Cliente> findByEmailOrNomeOrderByNomeAsc(String email, String nome);

    Optional<Cliente> findByCartaoSus(String cartaoSus);

    /** endereco is encrypted; cripta searches enderecoSearch and filters false positives after decrypting. */
    List<Cliente> findByEnderecoContaining(String words);

    long countByEnderecoContaining(String words);

    List<Cliente> findByEnderecoContainingAndNome(String words, String nome);
}
