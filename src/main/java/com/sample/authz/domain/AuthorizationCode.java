package com.sample.authz.domain;

import io.quarkus.hibernate.orm.panache.PanacheEntityBase;
import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

import java.time.Instant;
import java.util.UUID;

@Entity
@Table(name = "auth_codes")
public class AuthorizationCode extends PanacheEntityBase {
    @Id
    public String code;
    @Column(nullable = false)
    public UUID clientId;
    @Column(nullable = false)
    public UUID userId;
    @Column(nullable = false)
    public String redirectUri;
    @Column(nullable = false)
    public String scope;
    public String codeChallenge;
    public String codeChallengeMethod;
    @Column(nullable = false)
    public Instant createdAt;
    @Column(nullable = false)
    public Instant expiresAt;
    public String nonce;
}
