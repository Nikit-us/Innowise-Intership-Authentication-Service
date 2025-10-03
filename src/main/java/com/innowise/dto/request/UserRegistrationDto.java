package com.innowise.dto.request;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;

public record UserRegistrationDto(
        @NotNull(message = "User ID must not be null")
        Long userId,

        @NotBlank(message = "Login must not be blank")
        @Size(min = 6, message = "Login must be at least 6 characters")
        String login,

        @NotBlank(message = "Password must not be blank")
        @Size(min = 6, message = "Password must be at least 6 characters")
        String password
) {}