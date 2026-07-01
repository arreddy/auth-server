package com.example.authserver.service;

import com.example.authserver.config.JwtProperties;
import com.example.authserver.exception.AuthException;
import com.example.authserver.model.entity.RefreshToken;
import com.example.authserver.model.entity.User;
import com.example.authserver.repository.RefreshTokenRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.time.Duration;
import java.time.Instant;
import java.util.Optional;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.*;

@ExtendWith(MockitoExtension.class)
class TokenServiceTest {

    @Mock
    private RefreshTokenRepository refreshTokenRepository;

    @Mock
    private RefreshTokenRevocationService refreshTokenRevocationService;

    private TokenService tokenService;
    private User user;

    @BeforeEach
    void setUp() {
        JwtProperties properties = new JwtProperties(
                "auth-server", Duration.ofMinutes(15), Duration.ofDays(7), null, null, "kid");
        tokenService = new TokenService(refreshTokenRepository, refreshTokenRevocationService, properties);
        user = User.builder().id(UUID.randomUUID()).email("bob@example.com").build();
    }

    @Test
    void issueSavesTokenWithFamilyAndExpiry() {
        ArgumentCaptor<RefreshToken> captor = ArgumentCaptor.forClass(RefreshToken.class);
        when(refreshTokenRepository.save(any())).thenAnswer(inv -> inv.getArgument(0));

        TokenService.IssuedRefreshToken issued = tokenService.issue(user, "junit-agent");

        verify(refreshTokenRepository).save(captor.capture());
        RefreshToken saved = captor.getValue();
        assertThat(issued.rawToken()).isNotBlank();
        assertThat(saved.getUser()).isEqualTo(user);
        assertThat(saved.getFamilyId()).isNotNull();
        assertThat(saved.getDeviceInfo()).isEqualTo("junit-agent");
        assertThat(saved.getExpiresAt()).isAfter(Instant.now());
        assertThat(saved.isRevoked()).isFalse();
    }

    @Test
    void rotateRevokesOldTokenAndIssuesNewOneInSameFamily() {
        UUID familyId = UUID.randomUUID();
        RefreshToken existing = RefreshToken.builder()
                .id(UUID.randomUUID())
                .user(user)
                .tokenHash("irrelevant-hash")
                .familyId(familyId)
                .issuedAt(Instant.now().minusSeconds(60))
                .expiresAt(Instant.now().plusSeconds(3600))
                .build();

        when(refreshTokenRepository.findByTokenHash(anyString())).thenReturn(Optional.of(existing));
        when(refreshTokenRepository.save(any())).thenAnswer(inv -> inv.getArgument(0));

        TokenService.IssuedRefreshToken rotated = tokenService.rotate("some-raw-token");

        assertThat(rotated.entity().getFamilyId()).isEqualTo(familyId);
        assertThat(existing.isRevoked()).isTrue();
        assertThat(existing.getReplacedBy()).isEqualTo(rotated.entity().getId());
        verify(refreshTokenRevocationService, never()).revokeFamily(any());
    }

    @Test
    void rotateWithAlreadyRevokedTokenRevokesFamilyAndThrows() {
        UUID familyId = UUID.randomUUID();
        RefreshToken existing = RefreshToken.builder()
                .id(UUID.randomUUID())
                .user(user)
                .tokenHash("irrelevant-hash")
                .familyId(familyId)
                .issuedAt(Instant.now().minusSeconds(120))
                .expiresAt(Instant.now().plusSeconds(3600))
                .revokedAt(Instant.now().minusSeconds(60))
                .build();

        when(refreshTokenRepository.findByTokenHash(anyString())).thenReturn(Optional.of(existing));

        assertThatThrownBy(() -> tokenService.rotate("stolen-raw-token"))
                .isInstanceOf(AuthException.class)
                .hasMessageContaining("reuse");

        verify(refreshTokenRevocationService).revokeFamily(familyId);
        verify(refreshTokenRepository, never()).save(any());
    }

    @Test
    void rotateWithExpiredTokenThrows() {
        RefreshToken existing = RefreshToken.builder()
                .id(UUID.randomUUID())
                .user(user)
                .tokenHash("irrelevant-hash")
                .familyId(UUID.randomUUID())
                .issuedAt(Instant.now().minusSeconds(1000))
                .expiresAt(Instant.now().minusSeconds(1))
                .build();

        when(refreshTokenRepository.findByTokenHash(anyString())).thenReturn(Optional.of(existing));

        assertThatThrownBy(() -> tokenService.rotate("expired-raw-token"))
                .isInstanceOf(AuthException.class)
                .hasMessageContaining("expired");
    }

    @Test
    void rotateWithUnknownTokenThrowsInvalid() {
        when(refreshTokenRepository.findByTokenHash(anyString())).thenReturn(Optional.empty());

        assertThatThrownBy(() -> tokenService.rotate("unknown-raw-token"))
                .isInstanceOf(AuthException.class);
    }
}
