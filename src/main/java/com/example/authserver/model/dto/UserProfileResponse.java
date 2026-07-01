package com.example.authserver.model.dto;

import lombok.Builder;

import java.util.Set;
import java.util.UUID;

@Builder
public record UserProfileResponse(
        UUID id,
        String email,
        Set<String> roles
) {
}
