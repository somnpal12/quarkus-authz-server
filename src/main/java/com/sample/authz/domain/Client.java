package com.sample.authz.domain;



import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.core.JsonProcessingException;
import io.quarkus.hibernate.orm.panache.PanacheEntityBase;
import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;


import java.util.List;
import java.util.UUID;

@Entity
@Table(name = "clients")
public class Client extends PanacheEntityBase {

    @Id
    public UUID id;
    @Column(name = "client_id", unique = true, nullable = false)
    public String clientId;
    public String clientSecret; // bcrypt or null (public client)
    @Column(name = "redirect_uris", nullable = false)
    public String redirectUrisJson;
    @Column(name = "grant_types", nullable = false)
    public String grantTypesJson;
    @Column(name = "scopes", nullable = false)
    public String scopesJson;
    @Column(name = "token_endpoint_auth_method", nullable = false)
    public String tokenAuthMethod;
    @Column(name = "require_pkce", nullable = false)
    public boolean requirePkce;

    public List<String> redirectUris() {
        return jsonToList(redirectUrisJson);
    }

    public boolean supports(String grant) {
        return jsonToList(grantTypesJson).contains(grant);
    }

    public boolean scopeAllowed(String s) {
        return jsonToList(scopesJson).contains(s);
    }

    private static List<String> jsonToList(String j) {
        if (j == null) return List.of();
        ObjectMapper mapper = new ObjectMapper();
        try {
            return mapper.readValue(j, new TypeReference<List<String>>() {});
        } catch (JsonProcessingException e) {
            // Optionally log or handle the error
            return List.of();
        }
    }
}
