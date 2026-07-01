package com.example.authserver.controller;

import com.example.authserver.model.dto.LoginRequest;
import com.example.authserver.model.dto.RefreshRequest;
import com.example.authserver.model.dto.RegisterRequest;
import com.example.authserver.model.dto.RegisterResponse;
import com.example.authserver.model.dto.TokenResponse;
import com.example.authserver.model.dto.ValidateResponse;
import com.example.authserver.security.JwtPrincipal;
import com.example.authserver.service.AuthService;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/auth")
public class AuthController {

    private final AuthService authService;

    public AuthController(AuthService authService) {
        this.authService = authService;
    }

    @PostMapping("/register")
    public ResponseEntity<RegisterResponse> register(@Valid @RequestBody RegisterRequest request) {
        RegisterResponse response = authService.register(request.email(), request.password());
        return ResponseEntity.status(HttpStatus.CREATED).body(response);
    }

    @PostMapping("/login")
    public ResponseEntity<TokenResponse> login(@Valid @RequestBody LoginRequest request, HttpServletRequest httpRequest) {
        TokenResponse response = authService.login(request.email(), request.password(), httpRequest.getHeader("User-Agent"));
        return ResponseEntity.ok(response);
    }

    @PostMapping("/refresh")
    public ResponseEntity<TokenResponse> refresh(@Valid @RequestBody RefreshRequest request) {
        TokenResponse response = authService.refresh(request.refreshToken());
        return ResponseEntity.ok(response);
    }

    @PostMapping("/logout")
    public ResponseEntity<Void> logout(@Valid @RequestBody RefreshRequest request) {
        authService.logout(request.refreshToken());
        return ResponseEntity.noContent().build();
    }

    @PostMapping("/logout-all")
    public ResponseEntity<Void> logoutAll(@AuthenticationPrincipal JwtPrincipal principal) {
        authService.logoutAll(principal.userId());
        return ResponseEntity.noContent().build();
    }

    @GetMapping("/validate")
    public ResponseEntity<ValidateResponse> validate(@AuthenticationPrincipal JwtPrincipal principal) {
        ValidateResponse response = ValidateResponse.builder()
                .valid(true)
                .userId(principal.userId())
                .email(principal.email())
                .roles(principal.roles())
                .expiresAt(principal.expiresAt())
                .build();
        return ResponseEntity.ok(response);
    }
}
