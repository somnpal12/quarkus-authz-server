
package com.sample.authz.web;

import com.sample.authz.service.TokenService;
import jakarta.inject.Inject;
import jakarta.ws.rs.*;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.MultivaluedMap;
import jakarta.ws.rs.core.Response;

@Path("/oauth2/introspect")
@Consumes(MediaType.APPLICATION_FORM_URLENCODED)
@Produces(MediaType.APPLICATION_JSON)
public class IntrospectionResource {
    @Inject
    TokenService tokens;

    @POST
    public Response introspect(@HeaderParam("Authorization") String a, MultivaluedMap<String, String> form) {
        return Response.ok(tokens.introspect(a, form.getFirst("token"))).build();
    }
}
