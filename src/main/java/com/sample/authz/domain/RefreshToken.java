package com.sample.authz.domain;

import io.quarkus.hibernate.orm.panache.PanacheEntityBase;
import jakarta.persistence.*;

import java.time.Instant;
import java.util.UUID;

@Entity
@Table(name = "refresh_tokens")
public class RefreshToken extends PanacheEntityBase {
    @Id
    @GeneratedValue
    public UUID id;
    @Column(unique = true, nullable = false)
    public String token;
    @Column(nullable = false)
    public UUID clientId;
    @Column(nullable = false)
    public UUID userId;
    @Column(nullable = false)
    public String scope;
    @Column(nullable = false)
    public Instant createdAt;
    @Column(nullable = false)
    public Instant expiresAt;
    @Column(nullable = false)
    public boolean revoked = false;
}
