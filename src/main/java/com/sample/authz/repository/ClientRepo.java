package com.sample.authz.repository;

import com.sample.authz.domain.Client;
import io.quarkus.hibernate.orm.panache.PanacheRepository;
import jakarta.enterprise.context.ApplicationScoped;

import java.util.Optional;

@ApplicationScoped
public class ClientRepo implements PanacheRepository<Client> {
    public Optional<Client> findByClientId(String clientId) {
        return find("clientId", clientId).firstResultOptional();
    }

    public void deleteByClientId(String clientId) {
        delete("clientId", clientId);
    }
}
