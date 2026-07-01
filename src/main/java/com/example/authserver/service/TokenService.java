package com.example.authserver.service;

import com.example.authserver.config.JwtProperties;
import com.example.authserver.exception.AuthException;
import com.example.authserver.model.entity.RefreshToken;
import com.example.authserver.model.entity.User;
import com.example.authserver.repository.RefreshTokenRepository;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.Base64;
import java.util.UUID;

/**
 * Owns the lifecycle of opaque refresh tokens: issuance, rotation and reuse detection.
 * Only the SHA-256 hash of a refresh token is ever persisted; the raw value exists solely
 * in the response handed back to the client.
 */
@Service
@Slf4j
public class TokenService {

    private static final int TOKEN_BYTES = 32;
    private final SecureRandom secureRandom = new SecureRandom();

    private final RefreshTokenRepository refreshTokenRepository;
    private final RefreshTokenRevocationService refreshTokenRevocationService;
    private final JwtProperties jwtProperties;

    public TokenService(RefreshTokenRepository refreshTokenRepository,
                         RefreshTokenRevocationService refreshTokenRevocationService,
                         JwtProperties jwtProperties) {
        this.refreshTokenRepository = refreshTokenRepository;
        this.refreshTokenRevocationService = refreshTokenRevocationService;
        this.jwtProperties = jwtProperties;
    }

    public record IssuedRefreshToken(String rawToken, RefreshToken entity) {
    }

    /** Issues a brand-new refresh token, starting a new rotation family. */
    @Transactional
    public IssuedRefreshToken issue(User user, String deviceInfo) {
        return issue(user, UUID.randomUUID(), deviceInfo);
    }

    private IssuedRefreshToken issue(User user, UUID familyId, String deviceInfo) {
        String rawToken = generateRawToken();
        Instant now = Instant.now();
        RefreshToken entity = RefreshToken.builder()
                .user(user)
                .tokenHash(hash(rawToken))
                .familyId(familyId)
                .issuedAt(now)
                .expiresAt(now.plus(jwtProperties.refreshTokenTtl()))
                .deviceInfo(deviceInfo)
                .build();
        refreshTokenRepository.save(entity);
        return new IssuedRefreshToken(rawToken, entity);
    }

    /**
     * Validates the presented refresh token and rotates it: the old token is revoked and a new
     * one is issued in the same family. If a token that was already revoked is presented again,
     * that is treated as evidence of theft/replay and the entire family is revoked.
     */
    @Transactional
    public IssuedRefreshToken rotate(String rawToken) {
        RefreshToken existing = refreshTokenRepository.findByTokenHash(hash(rawToken))
                .orElseThrow(AuthException::tokenInvalid);

        if (existing.isRevoked()) {
            log.warn("Refresh token reuse detected for family {}; revoking family", existing.getFamilyId());
            refreshTokenRevocationService.revokeFamily(existing.getFamilyId());
            throw AuthException.refreshTokenReused();
        }

        if (existing.isExpired()) {
            throw AuthException.tokenExpired();
        }

        IssuedRefreshToken next = issue(existing.getUser(), existing.getFamilyId(), existing.getDeviceInfo());

        existing.setRevokedAt(Instant.now());
        existing.setReplacedBy(next.entity().getId());
        refreshTokenRepository.save(existing);

        return next;
    }

    @Transactional
    public User revoke(String rawToken) {
        RefreshToken existing = refreshTokenRepository.findByTokenHash(hash(rawToken))
                .orElseThrow(AuthException::tokenInvalid);
        existing.setRevokedAt(Instant.now());
        refreshTokenRepository.save(existing);
        return existing.getUser();
    }

    @Transactional
    public void revokeAllForUser(UUID userId) {
        refreshTokenRepository.revokeAllForUser(userId, Instant.now());
    }

    private String generateRawToken() {
        byte[] bytes = new byte[TOKEN_BYTES];
        secureRandom.nextBytes(bytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    private String hash(String rawToken) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] hashed = digest.digest(rawToken.getBytes(StandardCharsets.UTF_8));
            return Base64.getEncoder().encodeToString(hashed);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 not available", e);
        }
    }
}
