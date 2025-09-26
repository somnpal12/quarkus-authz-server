package com.sample.authz.web;

import jakarta.ws.rs.GET;
import jakarta.ws.rs.Path;
import jakarta.ws.rs.Produces;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.Response;
import org.eclipse.microprofile.config.inject.ConfigProperty;

import java.util.List;
import java.util.Map;

@Path("/.well-known/openid-configuration")
@Produces(MediaType.APPLICATION_JSON)
public class OidcMetadataResource {
    @ConfigProperty(name = "authz.issuer")
    String issuer;

    @GET
    public Response doc() {
        var base = issuer;
        var json = Map.ofEntries(
                Map.entry("issuer", base),
                Map.entry("authorization_endpoint", base + "/oauth2/authorize"),
                Map.entry("token_endpoint", base + "/oauth2/token"),
                Map.entry("userinfo_endpoint", base + "/oauth2/userinfo"),
                Map.entry("jwks_uri", base + "/oauth2/jwks"),
                Map.entry("revocation_endpoint", base + "/oauth2/revoke"),
                Map.entry("introspection_endpoint", base + "/oauth2/introspect"),
                Map.entry("response_types_supported", List.of("code")),
                Map.entry("grant_types_supported", List.of("authorization_code","refresh_token")),
                Map.entry("token_endpoint_auth_methods_supported", List.of("client_secret_basic","none")),
                Map.entry("id_token_signing_alg_values_supported", List.of("RS256")),
                Map.entry("code_challenge_methods_supported", List.of("S256","plain"))
        );
        return Response.ok(json).build();
    }
}
