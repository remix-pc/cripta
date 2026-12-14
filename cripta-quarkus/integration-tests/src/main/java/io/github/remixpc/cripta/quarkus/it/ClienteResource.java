package io.github.remixpc.cripta.quarkus.it;

import io.github.remixpc.cripta.BlindIndexer;
import io.github.remixpc.cripta.Normalize;
import io.github.remixpc.cripta.PasswordHasher;
import io.github.remixpc.cripta.TokenService;
import io.github.remixpc.cripta.hibernate.rotation.CriptaRotation;
import jakarta.inject.Inject;
import jakarta.persistence.EntityManager;
import jakarta.transaction.Transactional;
import jakarta.ws.rs.GET;
import jakarta.ws.rs.POST;
import jakarta.ws.rs.Path;
import jakarta.ws.rs.PathParam;
import jakarta.ws.rs.QueryParam;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

@Path("/clientes")
public class ClienteResource {
    @Inject EntityManager em;
    @Inject BlindIndexer indexer;
    @Inject PasswordHasher passwords;
    @Inject TokenService tokens;
    @Inject CriptaRotation rotation;

    @POST
    @Transactional
    public Map<String, Object> create(Cliente cliente) {
        em.persist(cliente);
        return Map.of("id", cliente.id);
    }

    @GET
    @Path("/{id}")
    public Cliente get(@PathParam("id") Long id) {
        return em.find(Cliente.class, id);
    }

    /** What the database holds. */
    @GET
    @Path("/{id}/raw")
    @Transactional
    public Map<String, Object> raw(@PathParam("id") Long id) {
        Object[] row = (Object[]) em.createNativeQuery("select cpf, email, emailBidx, cartao, nascimento from Cliente where id = ?1")
                .setParameter(1, id).getSingleResult();
        Map<String, Object> result = new LinkedHashMap<>();
        String[] names = {"cpf", "email", "emailBidx", "cartao", "nascimento"};
        for (int i = 0; i < names.length; i++) {
            result.put(names[i], row[i]);
        }
        return result;
    }

    @GET
    @Path("/por-email")
    public List<Cliente> byEmail(@QueryParam("email") String email) {
        return em.createQuery("from Cliente where emailBidx = :b", Cliente.class)
                .setParameter("b", indexer.index("Cliente.email", email, Normalize.LOWER_TRIM)).getResultList();
    }

    @GET
    @Path("/por-cartao")
    public List<Cliente> byCartao(@QueryParam("cartao") String cartao) {
        return em.createQuery("from Cliente where cartao = :c", Cliente.class).setParameter("c", cartao)
                .getResultList();
    }

    /** Password hashing and API tokens work in the image too. */
    @GET
    @Path("/servicos")
    public Map<String, Object> services() {
        String hash = passwords.hash("senha forte");
        TokenService.ApiKey key = tokens.newApiKey("ck");
        String signed = tokens.sign("pedido-1", java.time.Instant.now().plusSeconds(60), "Link.pedido");
        return Map.of("password", passwords.verify("senha forte", hash),
                "apiKey", tokens.matches(key.token(), key.hash()),
                "signed", "pedido-1".equals(tokens.verify(signed, "Link.pedido")),
                "columns", rotation.columns().size());
    }

    @POST
    @Path("/reindex")
    public Map<String, Object> reindex() {
        return Map.of("started", rotation.startReindex());
    }

    @GET
    @Path("/job")
    public CriptaRotation.JobState job() {
        return rotation.job();
    }
}
