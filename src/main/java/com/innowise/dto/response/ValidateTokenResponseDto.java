package com.innowise.dto.response;

public record ValidateTokenResponseDto(
        boolean valid,
        String login
) {
}
