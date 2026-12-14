package io.github.remixpc.cripta.hibernate;

import jakarta.persistence.Entity;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.Id;
import org.hibernate.annotations.TenantId;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;

@Entity
public class Pedido {
    public record Endereco(String rua, String cep) {
    }

    @Id
    @GeneratedValue
    Long id;

    @TenantId
    String tenant;

    @Encrypted
    String obs;

    @Encrypted
    Endereco endereco;

    @Encrypted
    List<String> tags = new ArrayList<>();

    @Encrypted
    Map<String, Integer> itens;

    @Encrypted(mode = Encrypted.Mode.DETERMINISTIC)
    String codigo;
}
