package com.sample.authz.service;

import jakarta.enterprise.context.ApplicationScoped;
import org.eclipse.microprofile.config.inject.ConfigProperty;

import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.cert.Certificate;
import java.util.Base64;
import java.util.Map;

@ApplicationScoped
public class CryptoService {
  @ConfigProperty(name="authz.keys.keystore-path") String ksPath;
  @ConfigProperty(name="authz.keys.keystore-password") String ksPass;
  @ConfigProperty(name="authz.keys.key-alias") String keyAlias;
  @ConfigProperty(name="authz.keys.key-password") String keyPass;

  private KeyStore keystore;
  private PrivateKey privateKey;
  private Certificate cert;

  void init(){
    if (keystore != null) return;
    try {
      keystore = KeyStore.getInstance("JKS");
      var is = Thread.currentThread().getContextClassLoader().getResourceAsStream(
        ksPath.replace("classpath:",""));
      keystore.load(is, ksPass.toCharArray());
      privateKey = (PrivateKey) keystore.getKey(keyAlias, keyPass.toCharArray());
      cert = keystore.getCertificate(keyAlias);
    } catch (Exception e) {
      throw new IllegalStateException("Keystore load failed: "+e.getMessage(), e);
    }
  }

  public PrivateKey privateKey(){
    init(); return privateKey;
  }
  public String currentKeyId(){ return keyAlias; }

  public Map<String,Object> publicJwk(){
    init();
    var pub = cert.getPublicKey();
    // Minimal RSA JWK (no x5c to keep simple). In production, provide full JWK.
    var kf = (java.security.interfaces.RSAPublicKey) pub;
    String n = Base64.getUrlEncoder().withoutPadding().encodeToString(kf.getModulus().toByteArray());
    String e = Base64.getUrlEncoder().withoutPadding().encodeToString(kf.getPublicExponent().toByteArray());
    return Map.of("kty","RSA","use","sig","alg","RS256","kid",currentKeyId(),"n",n,"e",e);
  }
}
