package com.innowise.dto.request;

import java.time.LocalDate;

public record UserCreateDto(
        String name,
        String surname,
        LocalDate birthDate,
        String email
) {}