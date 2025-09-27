package com.sample.authz.repository;

import com.sample.authz.domain.User;
import io.quarkus.hibernate.orm.panache.PanacheRepository;
import jakarta.enterprise.context.ApplicationScoped;

import java.util.Optional;

@ApplicationScoped
public class UserRepo implements PanacheRepository<User> {
    public Optional<User> byUsername(String u) {
        return find("username", u).firstResultOptional();
    }

    public void reset(String username, String newHash) {
        var u = byUsername(username).orElseThrow();
        u.passwordHash = newHash;
        persist(u);
    }
}
