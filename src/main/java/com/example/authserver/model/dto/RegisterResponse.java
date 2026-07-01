package com.example.authserver.model.dto;

import lombok.Builder;

import java.util.UUID;

@Builder
public record RegisterResponse(
        UUID id,
        String email
) {
}
