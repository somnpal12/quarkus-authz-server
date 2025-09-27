
package com.sample.authz.web;

import com.sample.authz.service.TokenService;
import jakarta.inject.Inject;
import jakarta.ws.rs.Consumes;
import jakarta.ws.rs.HeaderParam;
import jakarta.ws.rs.POST;
import jakarta.ws.rs.Path;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.MultivaluedMap;
import jakarta.ws.rs.core.Response;

@Path("/oauth2/revoke")
@Consumes(MediaType.APPLICATION_FORM_URLENCODED)
public class RevocationResource {
    @Inject
    TokenService tokens;

    @POST
    public Response revoke(@HeaderParam("Authorization") String a, MultivaluedMap<String, String> form) {
        tokens.revoke(a, form.getFirst("token"));
        return Response.noContent().build();
    }
}
