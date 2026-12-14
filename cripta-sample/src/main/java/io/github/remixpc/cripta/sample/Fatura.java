package io.github.remixpc.cripta.sample;

import io.github.remixpc.cripta.hibernate.Encrypted;
import jakarta.persistence.Entity;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.Id;

import java.math.BigDecimal;
import java.util.ArrayList;
import java.util.List;

/** An invoice of a multi-tenant app: with tenant keys on, each tenant's values use that tenant's key. */
@Entity
public class Fatura {
    public record Endereco(String rua, String cidade, String cep) {
    }

    public record Item(String descricao, BigDecimal valor) {
    }

    @Id
    @GeneratedValue
    private Long id;

    @io.github.remixpc.cripta.hibernate.TenantColumn
    private String tenant;

    @Encrypted
    private Endereco cobranca;

    @Encrypted
    private List<Item> itens = new ArrayList<>();

    @Encrypted
    private String observacao;

    public Long getId() { return id; }
    public String getTenant() { return tenant; }
    public void setTenant(String tenant) { this.tenant = tenant; }
    public Endereco getCobranca() { return cobranca; }
    public void setCobranca(Endereco cobranca) { this.cobranca = cobranca; }
    public List<Item> getItens() { return itens; }
    public void setItens(List<Item> itens) { this.itens = itens; }
    public String getObservacao() { return observacao; }
    public void setObservacao(String observacao) { this.observacao = observacao; }
}
