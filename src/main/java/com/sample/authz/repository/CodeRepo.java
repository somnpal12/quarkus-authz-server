
package com.sample.authz.repository;

import com.sample.authz.domain.AuthorizationCode;
import io.quarkus.hibernate.orm.panache.PanacheRepository;
import jakarta.enterprise.context.ApplicationScoped;

import java.util.Optional;

@ApplicationScoped
public class CodeRepo implements PanacheRepository<AuthorizationCode> {
    public Optional<AuthorizationCode> byCode(String c) {
        return find("code", c).firstResultOptional();
    }
}
