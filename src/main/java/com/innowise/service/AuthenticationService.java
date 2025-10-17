package com.innowise.service;

import com.innowise.dto.request.LoginRequestDto;
import com.innowise.dto.request.RefreshTokenRequestDto;
import com.innowise.dto.request.RegistrationDto;
import com.innowise.dto.request.UserCreateDto;
import com.innowise.dto.request.ValidateTokenRequestDto;
import com.innowise.dto.response.LoginResponseDto;
import com.innowise.dto.response.RefreshTokenResponseDto;
import com.innowise.dto.response.UserResponseDto;
import com.innowise.dto.response.ValidateTokenResponseDto;

public interface AuthenticationService {
    UserResponseDto register(RegistrationDto registrationDto);
    LoginResponseDto login(LoginRequestDto loginRequestDto);
    RefreshTokenResponseDto refreshToken(RefreshTokenRequestDto refreshTokenRequestDto);
    ValidateTokenResponseDto validateToken(ValidateTokenRequestDto validateTokenRequestDto);
}
