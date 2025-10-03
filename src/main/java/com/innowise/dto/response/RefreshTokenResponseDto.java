package com.innowise.dto.response;

public record RefreshTokenResponseDto(
        String accessToken,
        String refreshToken
) {
}
