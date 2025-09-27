
package com.sample.authz.service;

import at.favre.lib.crypto.bcrypt.BCrypt;
import com.sample.authz.domain.AuthorizationCode;
import com.sample.authz.domain.Client;
import com.sample.authz.domain.RefreshToken;
import com.sample.authz.domain.User;
import com.sample.authz.oidc.IdTokenService;
import com.sample.authz.repository.ClientRepo;
import com.sample.authz.repository.CodeRepo;
import com.sample.authz.repository.RefreshTokenRepo;
import com.sample.authz.repository.UserRepo;
import com.sample.authz.util.Errors;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import jakarta.ws.rs.WebApplicationException;
import jakarta.ws.rs.core.Response;
import org.eclipse.microprofile.config.inject.ConfigProperty;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.*;

@ApplicationScoped
public class TokenService {
    @Inject
    ClientRepo clients;
    @Inject
    UserRepo users;
    @Inject
    CodeRepo codes;
    @Inject
    RefreshTokenRepo refreshRepo;
    @Inject
    PkceService pkce;
    @Inject
    JwtService jwt;
    @Inject
    IdTokenService idTokens;
    @ConfigProperty(name = "authz.token.refresh-seconds")
    long refreshTtl;

    public Response exchangeCode(
            String code,
            String redirectUri,
            String codeVerifier,
            String authzHeader,
            String clientIdParam
    ) {
        Optional<Client> clientOpt = authenticate(authzHeader);
        if (clientOpt.isEmpty()) {
            if (clientIdParam == null)
                throw new WebApplicationException(Errors.unauthorized("invalid_client"));
            var c = clients.findByClientId(clientIdParam).orElseThrow(() -> new WebApplicationException(Errors.unauthorized("invalid_client")));
            if (!"none".equals(c.tokenAuthMethod))
                throw new WebApplicationException(Errors.unauthorized("client requires auth"));
            clientOpt = Optional.of(c);
        }
        var client = clientOpt.get();
        var ac = codes.byCode(code).orElseThrow(() -> new WebApplicationException(Errors.invalidGrant("invalid_code")));
        if (!client.id.equals(ac.clientId))
            throw new WebApplicationException(Errors.invalidGrant("code/client mismatch"));
        if (ac.expiresAt.isBefore(Instant.now()))
            throw new WebApplicationException(Errors.invalidGrant("code expired"));
        if (!ac.redirectUri.equals(redirectUri))
            throw new WebApplicationException(Errors.invalidGrant("redirect_uri mismatch"));
        if (ac.codeChallenge != null) {
            if (codeVerifier == null)
                throw new WebApplicationException(Errors.invalidGrant("code_verifier required"));
            if (!pkce.verify(ac.codeChallengeMethod, ac.codeChallenge, codeVerifier))
                throw new WebApplicationException(Errors.invalidGrant("pkce failed"));
        }
        var user = (User) User.findById(ac.userId);
        var scope = split(ac.scope);
        var access = jwt.issueAccessToken(user.id.toString(), user.username, client.clientId, scope);
        var refresh = issueRefresh(client, user, scope);
        String idToken = scope.contains("openid") ? idTokens.issue(user.id.toString(), user.username, client.clientId, ac.nonce, "urn:pwd", List.of("pwd")) : null;
        AuthorizationCode.delete("code", code);
        var body = new LinkedHashMap<String, Object>();
        body.put("access_token", access);
        body.put("token_type", "Bearer");
        body.put("expires_in", 900);
        body.put("refresh_token", refresh);
        body.put("scope", String.join(" ", scope));
        if (idToken != null) body.put("id_token", idToken);
        return Response.ok(body).build();
    }

    public Response refresh(String authz, String token) {
        var client = authenticate(authz).orElseThrow(() -> new WebApplicationException(Errors.unauthorized("invalid_client")));
        var rt = refreshRepo.byToken(token).orElseThrow(() -> new WebApplicationException(Errors.invalidGrant("invalid refresh_token")));
        var now = Instant.now();
        if (rt.revoked || rt.expiresAt.isBefore(now))
            throw new WebApplicationException(Errors.invalidGrant("refresh_token expired/revoked"));
        if (!rt.clientId.equals(client.id))
            throw new WebApplicationException(Errors.invalidGrant("client mismatch"));
        rt.revoked = true;
        rt.persist();
        var user = (User) User.findById(rt.userId);
        var scope = split(rt.scope);
        var access = jwt.issueAccessToken(rt.userId.toString(), user.username, client.clientId, scope);
        var newRefresh = issueRefresh(client, user, scope);
        return Response.ok(Map.of("access_token", access, "token_type", "Bearer", "expires_in", 900, "refresh_token", newRefresh, "scope", String.join(" ", scope))).build();
    }

    public Map<String, Object> introspect(String authz, String token) {
        authenticate(authz).orElseThrow(() -> new WebApplicationException(Errors.unauthorized("invalid_client")));
        var rtOpt = refreshRepo.byToken(token);
        if (rtOpt.isPresent()) {
            var rt = rtOpt.get();
            boolean active = !rt.revoked && rt.expiresAt.isAfter(Instant.now());
            return Map.of("active", active, "token_type", "refresh_token", "client_id", rt.clientId.toString(), "user_id", rt.userId.toString(), "scope", rt.scope, "exp", rt.expiresAt.getEpochSecond());
        }
        return Map.of("active", false);
    }

    public void revoke(String authz, String token) {
        authenticate(authz).orElseThrow(() -> new WebApplicationException(Errors.unauthorized("invalid_client")));
        refreshRepo.byToken(token).ifPresent(rt -> {
            rt.revoked = true;
            rt.persist();
        });
    }

    private Optional<Client> authenticate(String header) {
        if (header == null || !header.startsWith("Basic ")) return Optional.empty();
        var decoded = new String(Base64.getDecoder().decode(header.substring("Basic ".length())), StandardCharsets.UTF_8);
        int i = decoded.indexOf(':');
        if (i < 0) return Optional.empty();
        var id = decoded.substring(0, i);
        var secret = decoded.substring(i + 1);
        var cOpt = clients.findByClientId(id);
        if (cOpt.isEmpty()) return Optional.empty();
        var c = cOpt.get();
        if (c.clientSecret == null || c.clientSecret.isBlank()) return Optional.empty();
        var ok = BCrypt.verifyer().verify(secret.toCharArray(), c.clientSecret.toCharArray()).verified;
        return ok ? Optional.of(c) : Optional.empty();
    }

    private static Set<String> split(String s) {
        if (s == null || s.isBlank()) return Set.of();
        var out = new LinkedHashSet<String>();
        for (var p : s.trim().split("\s+")) out.add(p);
        return out;
    }

    private String issueRefresh(Client c, User u, Set<String> scope) {
        var rt = new RefreshToken();
        rt.token = random(48);
        rt.clientId = c.id;
        rt.userId = u.id;
        rt.scope = String.join(" ", scope);
        var now = Instant.now();
        rt.createdAt = now;
        rt.expiresAt = now.plusSeconds(refreshTtl);
        rt.revoked = false;
        rt.persist();
        return rt.token;
    }

    private static String random(int bytes) {
        var r = new java.security.SecureRandom();
        var b = new byte[bytes];
        r.nextBytes(b);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(b);
    }
}
