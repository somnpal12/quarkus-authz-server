package com.sample.authz.util;

import jakarta.ws.rs.NotFoundException;
import jakarta.ws.rs.core.Response;

import java.util.Map;

public final class Errors {
    private Errors() {
    }

    public static Response json(int status, Map<String, Object> body) {
        return Response.status(status).entity(body).build();
    }

    public static Response invalidRequest(String msg) {
        return json(400, Map.of("error", "invalid_request", "error_description", msg));
    }

    public static Response invalidGrant(String msg) {
        return json(400, Map.of("error", "invalid_grant", "error_description", msg));
    }

    public static Response unauthorized(String msg) {
        return Response.status(401).entity(Map.of("error", "unauthorized", "error_description", msg)).build();
    }

    public static RuntimeException notFound(String what) {
        return new NotFoundException(what + " not found");
    }
}
