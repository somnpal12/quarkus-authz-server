package com.sample.authz.service;

import com.sample.authz.domain.AuthorizationCode;
import com.sample.authz.domain.Client;
import com.sample.authz.domain.User;
import com.sample.authz.repo.ClientRepo;
import com.sample.authz.repo.UserRepo;
import com.sample.authz.util.Errors;
import io.vertx.core.json.Json;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import jakarta.ws.rs.WebApplicationException;
import jakarta.ws.rs.core.Response;
import org.eclipse.microprofile.config.inject.ConfigProperty;

import java.net.URI;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.*;
import java.util.stream.Collectors;

@ApplicationScoped
public class AuthorizationService {

    @Inject
    ClientRepo clients;
    @Inject
    UserRepo users;
    @Inject
    PkceService pkce;

    @ConfigProperty(name = "authz.issuer")
    String issuer;

    // TTLs
    private static final long CODE_TTL_SECONDS = 120;

    public record AuthContext(Client client, Set<String> scopes, String responseType,
                              String redirectUri, String codeChallenge, String codeChallengeMethod,
                              String nonce) {
    }

    /**
     * Validates the /authorize input (client, redirect, scopes, response_type, pkce presence).
     */
    public AuthContext validateAuthRequest(String responseType,
                                           String clientId,
                                           String redirectUri,
                                           String scopeStr,
                                           String codeChallenge,
                                           String codeChallengeMethod,
                                           String nonce) {
        if (!"code".equals(responseType)) {
            throw new WebApplicationException(Errors.invalidRequest("Only response_type=code is supported"));
        }

        var client = clients.findByClientId(clientId)
                .orElseThrow(() -> new WebApplicationException(Errors.invalidRequest("Unknown client_id")));

        // Exact redirect URI match
        if (redirectUri == null || client.redirectUris().stream().noneMatch(redirectUri::equals)) {
            throw new WebApplicationException(Errors.invalidRequest("redirect_uri mismatch"));
        }

        // PKCE: required for public clients (no secret) or when client.requirePkce = true
        var isPublic = client.clientSecret == null || client.clientSecret.isBlank();
        if (client.requirePkce || isPublic) {
            if (codeChallenge == null || codeChallenge.isBlank()) {
                throw new WebApplicationException(Errors.invalidRequest("PKCE code_challenge required"));
            }
            // We only fully verify at the token endpoint (needs verifier); here ensure method is acceptable
            if (codeChallengeMethod != null && !List.of("S256", "plain").contains(codeChallengeMethod)) {
                throw new WebApplicationException(Errors.invalidRequest("Unsupported code_challenge_method"));
            }
        }

        // scopes
        var requested = parseScopes(scopeStr);
        if (!clientScopesSuperset(client, requested)) {
            throw new WebApplicationException(Errors.invalidRequest("Invalid scope request"));
        }

        return new AuthContext(client, requested, responseType, redirectUri, codeChallenge, codeChallengeMethod, nonce);
    }

    /**
     * Issues an authorization code after user login & consent.
     */
    public String createCode(AuthContext ctx, User user) {
        var code = randomUrlSafe(48);
        var now = Instant.now();
        var ac = new AuthorizationCode();
        ac.code = code;
        ac.clientId = ctx.client().id;
        ac.userId = user.id;
        ac.redirectUri = ctx.redirectUri();
        ac.scope = String.join(" ", ctx.scopes());
        ac.codeChallenge = ctx.codeChallenge();
        ac.codeChallengeMethod = (ctx.codeChallengeMethod() == null) ? "S256" : ctx.codeChallengeMethod();
        ac.createdAt = now;
        ac.expiresAt = now.plusSeconds(CODE_TTL_SECONDS);
        ac.nonce = ctx.nonce();
        ac.persist();
        return code;
    }

    public Response redirectBack(String redirectUri, String code, String state) {
        var uri = URI.create(redirectUri + (redirectUri.contains("?") ? "&" : "?")
                + "code=" + urlEncode(code)
                + (state != null ? "&state=" + urlEncode(state) : ""));
        return Response.seeOther(uri).build();
    }

    // ---------- helpers ----------

    private static Set<String> parseScopes(String scopeStr) {
        if (scopeStr == null || scopeStr.isBlank()) return Set.of();
        return Arrays.stream(scopeStr.trim().split("\\s+")).collect(Collectors.toCollection(LinkedHashSet::new));
    }

    private static boolean clientScopesSuperset(Client c, Set<String> req) {
        var allowed = new LinkedHashSet<>(Json.decodeValue(c.scopesJson, List.class));
        return allowed.containsAll(req);
    }

    private static String randomUrlSafe(int bytes) {
        var rnd = new SecureRandom();
        var buf = new byte[bytes];
        rnd.nextBytes(buf);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(buf);
    }

    private static String urlEncode(String s) {
        return java.net.URLEncoder.encode(s, java.nio.charset.StandardCharsets.UTF_8);
    }
}