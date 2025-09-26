package com.sample.authz.service;

import io.smallrye.jwt.algorithm.SignatureAlgorithm;
import io.smallrye.jwt.build.Jwt;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import org.eclipse.microprofile.config.inject.ConfigProperty;

import java.time.Instant;
import java.util.Set;

@ApplicationScoped
public class JwtService {
  @Inject CryptoService crypto;
  @ConfigProperty(name="authz.issuer") String issuer;
  @ConfigProperty(name="authz.token.access-seconds") long accessSeconds;

  public String issueAccessToken(String userId, String username, String clientId, Set<String> scope){
    var now = Instant.now();
    return Jwt.claims()
      .issuer(issuer)
      .subject(userId)
      .upn(username)
      .audience(clientId)
      .issuedAt(now)
      .expiresAt(now.plusSeconds(accessSeconds))
      .claim("scope", String.join(" ", scope))
      .jws().algorithm(SignatureAlgorithm.RS256).keyId(crypto.currentKeyId()).sign(crypto.privateKey());
  }
}
