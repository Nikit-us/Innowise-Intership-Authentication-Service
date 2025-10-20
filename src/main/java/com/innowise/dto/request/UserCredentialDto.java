package com.innowise.dto.request;

public record UserCredentialDto(
        Long userId,
        String login,
        String password
) {
}
