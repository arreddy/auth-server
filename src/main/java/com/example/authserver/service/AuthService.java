package com.example.authserver.service;

import com.example.authserver.model.dto.RegisterResponse;
import com.example.authserver.model.dto.TokenResponse;
import com.example.authserver.model.entity.User;
import com.example.authserver.security.JwtTokenProvider;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.stereotype.Service;

import java.util.UUID;

@Service
public class AuthService {

    private static final String TOKEN_TYPE = "Bearer";

    private final UserService userService;
    private final TokenService tokenService;
    private final JwtTokenProvider jwtTokenProvider;
    private final AuthenticationManager authenticationManager;

    public AuthService(UserService userService,
                        TokenService tokenService,
                        JwtTokenProvider jwtTokenProvider,
                        AuthenticationManager authenticationManager) {
        this.userService = userService;
        this.tokenService = tokenService;
        this.jwtTokenProvider = jwtTokenProvider;
        this.authenticationManager = authenticationManager;
    }

    public RegisterResponse register(String email, String password) {
        User user = userService.register(email, password);
        return RegisterResponse.builder().id(user.getId()).email(user.getEmail()).build();
    }

    public TokenResponse login(String email, String password, String deviceInfo) {
        authenticationManager.authenticate(new UsernamePasswordAuthenticationToken(email, password));
        User user = userService.getByEmail(email);
        return issueTokenPair(user, deviceInfo);
    }

    public TokenResponse refresh(String rawRefreshToken) {
        TokenService.IssuedRefreshToken rotated = tokenService.rotate(rawRefreshToken);
        User user = rotated.entity().getUser();
        String accessToken = jwtTokenProvider.generateAccessToken(user);
        return buildTokenResponse(accessToken, rotated.rawToken());
    }

    public void logout(String rawRefreshToken) {
        tokenService.revoke(rawRefreshToken);
    }

    public void logoutAll(UUID userId) {
        tokenService.revokeAllForUser(userId);
    }

    private TokenResponse issueTokenPair(User user, String deviceInfo) {
        String accessToken = jwtTokenProvider.generateAccessToken(user);
        TokenService.IssuedRefreshToken refreshToken = tokenService.issue(user, deviceInfo);
        return buildTokenResponse(accessToken, refreshToken.rawToken());
    }

    private TokenResponse buildTokenResponse(String accessToken, String refreshToken) {
        return TokenResponse.builder()
                .accessToken(accessToken)
                .refreshToken(refreshToken)
                .tokenType(TOKEN_TYPE)
                .expiresIn(jwtTokenProvider.getAccessTokenTtlSeconds())
                .build();
    }
}
