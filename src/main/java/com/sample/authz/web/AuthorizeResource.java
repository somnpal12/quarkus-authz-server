
package com.sample.authz.web;

import at.favre.lib.crypto.bcrypt.BCrypt;
import com.sample.authz.repository.UserRepo;
import com.sample.authz.service.AuthorizationService;
import com.sample.authz.util.Errors;
import jakarta.inject.Inject;
import jakarta.ws.rs.*;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.Response;

import java.io.InputStream;

@Path("/oauth2/authorize")
public class AuthorizeResource {
    @Inject
    AuthorizationService authz;
    @Inject
    UserRepo users;

    private String tpl(String p) {
        try (InputStream is = getClass().getResourceAsStream(p)) {
            return new String(is.readAllBytes());
        } catch (Exception e) {
            return "<h3>Template missing</h3>";
        }
    }

    @GET
    public Response get(
            @QueryParam("response_type") String responseType,
            @QueryParam("client_id") String clientId,
            @QueryParam("redirect_uri") String redirectUri,
            @QueryParam("scope") String scope,
            @QueryParam("state") String state,
            @QueryParam("code_challenge") String cc,
            @QueryParam("code_challenge_method")
            @DefaultValue("S256") String ccm,
            @QueryParam("nonce") String nonce
    ) {
        var page = tpl("/META-INF/resources/login.html").replace("{{client_id}}", clientId == null ? "" : clientId).replace("{{redirect_uri}}", redirectUri == null ? "" : redirectUri).replace("{{scope}}", scope == null ? "" : scope).replace("{{state}}", state == null ? "" : state).replace("{{code_challenge}}", cc == null ? "" : cc).replace("{{code_challenge_method}}", ccm == null ? "S256" : ccm).replace("{{nonce}}", nonce == null ? "" : nonce);
        return Response.ok(page).build();
    }

    @POST
    @Consumes(MediaType.APPLICATION_FORM_URLENCODED)
    public Response post(@FormParam("username") String u, @FormParam("password") String p, @FormParam("client_id") String clientId, @FormParam("redirect_uri") String redirectUri, @FormParam("scope") String scope, @FormParam("state") String state, @FormParam("code_challenge") String cc, @FormParam("code_challenge_method") @DefaultValue("S256") String ccm, @FormParam("nonce") String nonce) {
        var ctx = authz.validate(clientId, redirectUri, scope, cc, ccm, nonce, state);
        var user = users.byUsername(u).orElse(null);
        if (user == null) return Errors.invalidRequest("invalid credentials");
        if (!BCrypt.verifyer().verify(p.toCharArray(), user.passwordHash.toCharArray()).verified)
            return Errors.invalidRequest("invalid credentials");
        var code = authz.createCode(ctx, user);
        return authz.redirectBack(redirectUri, code, state);
    }
}
