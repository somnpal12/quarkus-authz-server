
package com.sample.authz.oidc;

import com.sample.authz.service.CryptoService;
import io.smallrye.jwt.algorithm.SignatureAlgorithm;
import io.smallrye.jwt.build.Jwt;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import org.eclipse.microprofile.config.inject.ConfigProperty;

import java.time.Instant;
import java.util.List;

@ApplicationScoped
public class IdTokenService {
    @Inject
    CryptoService crypto;
    @ConfigProperty(name = "authz.issuer")
    String issuer;
    @ConfigProperty(name = "authz.token.idtoken-seconds")
    long idExp;

    public String issue(String uid, String uname, String aud, String nonce, String acr, List<String> amr) {
        var now = Instant.now();
        return Jwt.claims().issuer(issuer).subject(uid).audience(aud).issuedAt(now).expiresAt(now.plusSeconds(idExp))
                .claim("nonce", nonce).claim("acr", acr).claim("amr", amr).claim("name", uname).claim("preferred_username", uname)
                .jws().algorithm(SignatureAlgorithm.RS256).keyId(crypto.currentKeyId()).sign(crypto.privateKey());
    }
}
