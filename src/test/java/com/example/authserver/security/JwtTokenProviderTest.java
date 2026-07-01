package com.example.authserver.security;

import com.example.authserver.config.JwtProperties;
import com.example.authserver.exception.AuthException;
import com.example.authserver.model.entity.User;
import com.nimbusds.jwt.JWTClaimsSet;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.time.Duration;
import java.util.Set;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class JwtTokenProviderTest {

    private User user;

    @BeforeEach
    void setUp() {
        user = User.builder()
                .id(UUID.randomUUID())
                .email("alice@example.com")
                .passwordHash("irrelevant")
                .roles(Set.of("ROLE_USER"))
                .enabled(true)
                .build();
    }

    private JwtTokenProvider providerWithTtl(Duration accessTokenTtl) throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        KeyPair keyPair = generator.generateKeyPair();
        RsaKeyMaterial keyMaterial = new RsaKeyMaterial(
                (RSAPrivateKey) keyPair.getPrivate(), (RSAPublicKey) keyPair.getPublic(), "test-kid");
        JwtProperties properties = new JwtProperties("auth-server", accessTokenTtl, Duration.ofDays(7), null, null, "test-kid");
        return new JwtTokenProvider(keyMaterial, properties);
    }

    @Test
    void generatesTokenWithExpectedClaims() throws Exception {
        JwtTokenProvider provider = providerWithTtl(Duration.ofMinutes(15));

        String token = provider.generateAccessToken(user);
        JWTClaimsSet claims = provider.validateAndParse(token);

        assertThat(claims.getSubject()).isEqualTo(user.getId().toString());
        assertThat(claims.getStringClaim("email")).isEqualTo("alice@example.com");
        assertThat(claims.getStringListClaim("roles")).containsExactly("ROLE_USER");
        assertThat(claims.getIssuer()).isEqualTo("auth-server");
    }

    @Test
    void rejectsExpiredToken() throws Exception {
        JwtTokenProvider provider = providerWithTtl(Duration.ofSeconds(-30));

        String token = provider.generateAccessToken(user);

        assertThatThrownBy(() -> provider.validateAndParse(token))
                .isInstanceOf(AuthException.class)
                .hasMessageContaining("expired");
    }

    @Test
    void rejectsTamperedSignature() throws Exception {
        JwtTokenProvider provider = providerWithTtl(Duration.ofMinutes(15));
        String token = provider.generateAccessToken(user);

        String[] parts = token.split("\\.");
        String tamperedSignature = new StringBuilder(parts[2]).reverse().toString();
        String tamperedToken = parts[0] + "." + parts[1] + "." + tamperedSignature;

        assertThatThrownBy(() -> provider.validateAndParse(tamperedToken))
                .isInstanceOf(AuthException.class);
    }

    @Test
    void rejectsTokenSignedByDifferentKey() throws Exception {
        JwtTokenProvider issuer = providerWithTtl(Duration.ofMinutes(15));
        JwtTokenProvider verifier = providerWithTtl(Duration.ofMinutes(15));

        String token = issuer.generateAccessToken(user);

        assertThatThrownBy(() -> verifier.validateAndParse(token))
                .isInstanceOf(AuthException.class);
    }
}
