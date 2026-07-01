package com.example.authserver.controller;

import com.example.authserver.security.RsaKeyMaterial;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.RSAKey;
import org.springframework.http.MediaType;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.Map;

/** Publishes the public half of the RS256 signing key so other services can verify tokens locally, without contacting this service. */
@RestController
public class JwksController {

    private final RsaKeyMaterial keyMaterial;

    public JwksController(RsaKeyMaterial keyMaterial) {
        this.keyMaterial = keyMaterial;
    }

    @GetMapping(value = "/.well-known/jwks.json", produces = MediaType.APPLICATION_JSON_VALUE)
    public Map<String, Object> jwks() {
        RSAKey jwk = new RSAKey.Builder(keyMaterial.publicKey())
                .keyID(keyMaterial.kid())
                .keyUse(KeyUse.SIGNATURE)
                .algorithm(com.nimbusds.jose.JWSAlgorithm.RS256)
                .build();
        return new JWKSet(jwk).toJSONObject();
    }
}
