
package com.sample.authz.web;

import com.sample.authz.service.TokenService;
import com.sample.authz.util.Errors;
import jakarta.inject.Inject;
import jakarta.ws.rs.*;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.Response;

@Path("/oauth2/token")
@Consumes(MediaType.APPLICATION_FORM_URLENCODED)
@Produces(MediaType.APPLICATION_JSON)
public class TokenResource {
    @Inject
    TokenService tokens;

    /*@POST
    public Response token(@HeaderParam("Authorization") String authz,
                          MultivaluedMap<String, String> form) {
        var g = form.getFirst("grant_type");
        if (g == null) return Errors.invalidRequest("grant_type required");
        return switch (g) {
            case "authorization_code" ->
                    tokens.exchangeCode(form.getFirst("code"), form.getFirst("redirect_uri"), form.getFirst("code_verifier"), authz, form.getFirst("client_id"));
            case "refresh_token" -> tokens.refresh(authz, form.getFirst("refresh_token"));
            case "client_credentials" -> tokens.clientCredentials(authz);
            default -> Errors.invalidGrant("unsupported grant");
        };
    }*/
    @POST
    public Response token(@FormParam("grant_type") String grantType,
                          @FormParam("code") String code,
                          @FormParam("redirect_uri") String redirectUri,
                          @FormParam("code_verifier") String codeVerifier,
                          @FormParam("client_id") String clientId,
                          @HeaderParam("Authorization") String authz) {
        Response res = switch (grantType) {
            case "authorization_code" -> tokens.exchangeCode(code, redirectUri, codeVerifier, authz, clientId);
            case "refresh_token" -> tokens.refresh(authz, /* also accept body param */ null);
            //case "client_credentials" -> tokens.clientCredentials(authz);
            default -> Errors.invalidGrant("unsupported grant");
        };
        return res;
    }
}
