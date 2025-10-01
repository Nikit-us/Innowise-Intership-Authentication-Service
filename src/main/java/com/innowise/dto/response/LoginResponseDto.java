package com.innowise.dto.response;

public record LoginResponseDto(
        String accessToken,
        String refreshToken
) {
}
