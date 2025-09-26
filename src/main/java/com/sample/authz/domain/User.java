package com.sample.authz.domain;

import io.quarkus.hibernate.orm.panache.PanacheEntityBase;
import jakarta.persistence.*;

import java.util.UUID;

@Entity
@Table(name = "users")
public class User extends PanacheEntityBase {
    @Id
    @GeneratedValue
    public UUID id;
    @Column(unique = true, nullable = false)
    public String username;
    @Column(nullable = false)
    public String passwordHash;
}
