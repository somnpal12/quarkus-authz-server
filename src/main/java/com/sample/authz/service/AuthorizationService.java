package com.sample.authz.service;

import com.sample.authz.domain.AuthorizationCode;
import com.sample.authz.domain.Client;
import com.sample.authz.domain.User;
import com.sample.authz.repository.ClientRepo;
import com.sample.authz.util.Errors;
import io.vertx.core.json.Json;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import jakarta.ws.rs.WebApplicationException;
import jakarta.ws.rs.core.Response;

import java.net.URI;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.Set;
import java.util.stream.Collectors;

@ApplicationScoped
public class AuthorizationService {
    @Inject
    ClientRepo clients;
    private static final long CODE_TTL = 120;

    public record AuthContext(Client client, Set<String> scopes, String redirectUri, String codeChallenge,
                              String codeChallengeMethod, String nonce, String state) {
    }

    public AuthContext validate(String clientId, String redirectUri, String scope, String codeChallenge, String method, String nonce, String state) {
        var client = clients.findByClientId(clientId).orElseThrow(() -> new WebApplicationException(Errors.invalidRequest("Unknown client_id")));
        if (redirectUri == null || client.redirectUris().stream().noneMatch(redirectUri::equals))
            throw new WebApplicationException(Errors.invalidRequest("redirect_uri mismatch"));
        var isPublic = client.clientSecret == null || client.clientSecret.isBlank();
        if (client.requirePkce || isPublic) {
            if (codeChallenge == null || codeChallenge.isBlank())
                throw new WebApplicationException(Errors.invalidRequest("code_challenge required"));
            if (method != null && !java.util.List.of("S256", "plain").contains(method))
                throw new WebApplicationException(Errors.invalidRequest("bad code_challenge_method"));
        }
        var req = parseScopes(scope);
        if (!clientScopesSuperset(client, req))
            throw new WebApplicationException(Errors.invalidRequest("invalid scope"));
        return new AuthContext(client, req, redirectUri, codeChallenge, method, nonce, state);
    }

    public String createCode(AuthContext ctx, User user) {
        var code = random(48);
        var now = Instant.now();
        var ac = new AuthorizationCode();
        ac.code = code;
        ac.clientId = ctx.client().id;
        ac.userId = user.id;
        ac.redirectUri = ctx.redirectUri();
        ac.scope = String.join(" ", ctx.scopes());
        ac.codeChallenge = ctx.codeChallenge();
        ac.codeChallengeMethod = ctx.codeChallengeMethod() == null ? "S256" : ctx.codeChallengeMethod();
        ac.createdAt = now;
        ac.expiresAt = now.plusSeconds(CODE_TTL);
        ac.nonce = ctx.nonce();
        ac.persist();
        return code;
    }

    public Response redirectBack(String redirectUri, String code, String state) {
        var uri = URI.create(redirectUri + (redirectUri.contains("?") ? "&" : "?") + "code=" + enc(code) + (state != null ? "&state=" + enc(state) : ""));
        return Response.seeOther(uri).build();
    }

    private static Set<String> parseScopes(String s) {
        if (s == null || s.isBlank()) return java.util.Set.of();
        return java.util.Arrays.stream(s.trim().split("\s+")).collect(Collectors.toCollection(java.util.LinkedHashSet::new));
    }

    private static boolean clientScopesSuperset(Client c, Set<String> req) {
        var allowed = new java.util.LinkedHashSet<>(Json.decodeValue(c.scopesJson, java.util.List.class));
        return allowed.containsAll(req);
    }

    private static String random(int bytes) {
        var r = new SecureRandom();
        var b = new byte[bytes];
        r.nextBytes(b);
        return java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(b);
    }

    private static String enc(String s) {
        return java.net.URLEncoder.encode(s, java.nio.charset.StandardCharsets.UTF_8);
    }
}
