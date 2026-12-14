package io.github.remixpc.cripta.sample;

import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;

public interface FaturaRepository extends JpaRepository<Fatura, Long> {
    List<Fatura> findByTenant(String tenant);
}
