package com.sample.authz.service;

import jakarta.enterprise.context.ApplicationScoped;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Base64;

@ApplicationScoped
public class PkceService {

    public boolean verify(String method, String codeChallenge, String verifier) {
        if (codeChallenge == null || codeChallenge.isBlank()) return false;
        if (verifier == null || verifier.isBlank()) return false;

        method = (method == null) ? "plain" : method;

        return switch (method) {
            case "S256" -> s256(verifier).equals(codeChallenge);
            case "plain" -> verifier.equals(codeChallenge);
            default -> false;
        };
    }

    private String s256(String verifier) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] digest = md.digest(verifier.getBytes(StandardCharsets.US_ASCII));
            return Base64.getUrlEncoder().withoutPadding().encodeToString(digest);
        } catch (Exception e) {
            throw new IllegalStateException("PKCE S256 failed", e);
        }
    }
}
