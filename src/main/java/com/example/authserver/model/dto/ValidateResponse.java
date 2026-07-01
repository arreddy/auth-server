package com.example.authserver.model.dto;

import lombok.Builder;

import java.time.Instant;
import java.util.List;
import java.util.UUID;

@Builder
public record ValidateResponse(
        boolean valid,
        UUID userId,
        String email,
        List<String> roles,
        Instant expiresAt
) {
}
