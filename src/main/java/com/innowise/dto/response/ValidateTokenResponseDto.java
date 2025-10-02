package com.innowise.dto.response;

public record ValidateTokenResponseDto(
        boolean valid,
        Long userId,
        String tokenType
) {
}
