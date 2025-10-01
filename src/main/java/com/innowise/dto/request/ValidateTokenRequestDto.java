package com.innowise.dto.request;

import jakarta.validation.constraints.NotBlank;

public record ValidateTokenRequestDto(
        @NotBlank(message = "Token must not be blank")
        String token
) {}
