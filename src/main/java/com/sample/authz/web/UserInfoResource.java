
package com.sample.authz.web;

import jakarta.ws.rs.GET;
import jakarta.ws.rs.HeaderParam;
import jakarta.ws.rs.Path;
import jakarta.ws.rs.Produces;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.Response;

import java.util.Map;

@Path("/oauth2/userinfo")
@Produces(MediaType.APPLICATION_JSON)
public class UserInfoResource {
    @GET
    public Response info(@HeaderParam("Authorization") String bearer) {
        return Response.ok(Map.of("sub", "dev-user", "preferred_username", "alice")).build();
    }
}
