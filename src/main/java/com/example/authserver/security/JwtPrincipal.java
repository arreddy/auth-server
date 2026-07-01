package com.example.authserver.security;

import java.time.Instant;
import java.util.List;
import java.util.UUID;

/** Principal resolved purely from a validated access token's claims — no DB lookup on the request path. */
public record JwtPrincipal(UUID userId, String email, List<String> roles, Instant expiresAt) {
}
