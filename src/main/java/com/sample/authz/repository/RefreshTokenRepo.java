
package com.sample.authz.repository;

import com.sample.authz.domain.RefreshToken;
import io.quarkus.hibernate.orm.panache.PanacheRepository;
import jakarta.enterprise.context.ApplicationScoped;

import java.util.Optional;

@ApplicationScoped
public class RefreshTokenRepo implements PanacheRepository<RefreshToken> {
    public Optional<RefreshToken> byToken(String t) {
        return find("token", t).firstResultOptional();
    }
}
