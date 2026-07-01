package com.example.authserver.config;

import com.example.authserver.security.RsaKeyMaterial;
import lombok.extern.slf4j.Slf4j;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.io.Resource;
import org.springframework.core.io.ResourceLoader;

import java.io.IOException;
import java.io.InputStream;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.NoSuchAlgorithmException;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.InvalidKeySpecException;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;

/**
 * Loads the RS256 key pair used to sign/verify access tokens.
 * Falls back to an ephemeral in-memory key pair when no PEM files are configured/found,
 * which keeps local development working without any manual key generation step.
 */
@Configuration
@EnableConfigurationProperties(JwtProperties.class)
@Slf4j
public class JwtKeyConfig {

    private final ResourceLoader resourceLoader;

    public JwtKeyConfig(ResourceLoader resourceLoader) {
        this.resourceLoader = resourceLoader;
    }

    @Bean
    public RsaKeyMaterial rsaKeyMaterial(JwtProperties properties) throws Exception {
        String kid = properties.kid() != null ? properties.kid() : "default";

        if (properties.privateKeyPath() != null && properties.publicKeyPath() != null) {
            Resource privateResource = resourceLoader.getResource(properties.privateKeyPath());
            Resource publicResource = resourceLoader.getResource(properties.publicKeyPath());
            if (privateResource.exists() && publicResource.exists()) {
                RSAPrivateKey privateKey = readPrivateKey(privateResource);
                RSAPublicKey publicKey = readPublicKey(publicResource);
                log.info("Loaded RSA key pair for JWT signing from configured PEM files (kid={})", kid);
                return new RsaKeyMaterial(privateKey, publicKey, kid);
            }
        }

        log.warn("No RSA key pair found at configured paths; generating an ephemeral in-memory key pair. " +
                "Tokens will become invalid on restart - configure jwt.private-key-path/jwt.public-key-path for a stable key in real deployments.");
        KeyPair keyPair = generateEphemeralKeyPair();
        return new RsaKeyMaterial((RSAPrivateKey) keyPair.getPrivate(), (RSAPublicKey) keyPair.getPublic(), kid);
    }

    private KeyPair generateEphemeralKeyPair() throws NoSuchAlgorithmException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        return generator.generateKeyPair();
    }

    private RSAPrivateKey readPrivateKey(Resource resource) throws IOException, NoSuchAlgorithmException, InvalidKeySpecException {
        byte[] der = readPemBytes(resource);
        KeyFactory keyFactory = KeyFactory.getInstance("RSA");
        return (RSAPrivateKey) keyFactory.generatePrivate(new PKCS8EncodedKeySpec(der));
    }

    private RSAPublicKey readPublicKey(Resource resource) throws IOException, NoSuchAlgorithmException, InvalidKeySpecException {
        byte[] der = readPemBytes(resource);
        KeyFactory keyFactory = KeyFactory.getInstance("RSA");
        return (RSAPublicKey) keyFactory.generatePublic(new X509EncodedKeySpec(der));
    }

    private byte[] readPemBytes(Resource resource) throws IOException {
        String pem;
        try (InputStream in = resource.getInputStream()) {
            pem = new String(in.readAllBytes());
        }
        String base64 = pem
                .replaceAll("-----BEGIN (.*)-----", "")
                .replaceAll("-----END (.*)-----", "")
                .replaceAll("\\s", "");
        return Base64.getDecoder().decode(base64);
    }
}
