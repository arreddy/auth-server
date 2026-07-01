package com.example.authserver.security;

import com.example.authserver.config.JwtProperties;
import com.example.authserver.exception.AuthException;
import com.example.authserver.model.entity.User;
import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.crypto.RSASSAVerifier;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import org.springframework.stereotype.Component;

import java.text.ParseException;
import java.time.Instant;
import java.util.Date;
import java.util.List;
import java.util.UUID;

@Component
public class JwtTokenProvider {

    private final RsaKeyMaterial keyMaterial;
    private final JwtProperties properties;

    public JwtTokenProvider(RsaKeyMaterial keyMaterial, JwtProperties properties) {
        this.keyMaterial = keyMaterial;
        this.properties = properties;
    }

    public String generateAccessToken(User user) {
        Instant now = Instant.now();
        Instant expiry = now.plus(properties.accessTokenTtl());

        JWTClaimsSet claims = new JWTClaimsSet.Builder()
                .subject(user.getId().toString())
                .claim("email", user.getEmail())
                .claim("roles", List.copyOf(user.getRoles()))
                .issuer(properties.issuer())
                .issueTime(Date.from(now))
                .expirationTime(Date.from(expiry))
                .jwtID(UUID.randomUUID().toString())
                .build();

        JWSHeader header = new JWSHeader.Builder(JWSAlgorithm.RS256)
                .keyID(keyMaterial.kid())
                .type(com.nimbusds.jose.JOSEObjectType.JWT)
                .build();

        SignedJWT signedJWT = new SignedJWT(header, claims);
        try {
            signedJWT.sign(new RSASSASigner(keyMaterial.privateKey()));
        } catch (JOSEException e) {
            throw new IllegalStateException("Failed to sign access token", e);
        }
        return signedJWT.serialize();
    }

    /** Validates signature, issuer and expiry; throws AuthException on any failure. */
    public JWTClaimsSet validateAndParse(String token) {
        SignedJWT signedJWT;
        try {
            signedJWT = SignedJWT.parse(token);
        } catch (ParseException e) {
            throw AuthException.tokenInvalid();
        }

        try {
            if (!signedJWT.verify(new RSASSAVerifier(keyMaterial.publicKey()))) {
                throw AuthException.tokenInvalid();
            }
        } catch (JOSEException e) {
            throw AuthException.tokenInvalid();
        }

        JWTClaimsSet claims;
        try {
            claims = signedJWT.getJWTClaimsSet();
        } catch (ParseException e) {
            throw AuthException.tokenInvalid();
        }

        if (!properties.issuer().equals(claims.getIssuer())) {
            throw AuthException.tokenInvalid();
        }

        Date expirationTime = claims.getExpirationTime();
        if (expirationTime == null || expirationTime.before(new Date())) {
            throw AuthException.tokenExpired();
        }

        return claims;
    }

    public long getAccessTokenTtlSeconds() {
        return properties.accessTokenTtl().toSeconds();
    }
}
