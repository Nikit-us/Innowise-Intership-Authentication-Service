package com.innowise.service.impl;

import com.innowise.dto.request.LoginRequestDto;
import com.innowise.dto.request.RefreshTokenRequestDto;
import com.innowise.dto.request.UserRegistrationDto;
import com.innowise.dto.request.ValidateTokenRequestDto;
import com.innowise.dto.response.LoginResponseDto;
import com.innowise.dto.response.RefreshTokenResponseDto;
import com.innowise.dto.response.ValidateTokenResponseDto;
import com.innowise.exception.InvalidTokenException;
import com.innowise.exception.TokenExpiredException;
import com.innowise.exception.TokenRevokedException;
import com.innowise.model.RefreshToken;
import com.innowise.model.UserCredential;
import com.innowise.service.AuthenticationService;
import com.innowise.service.RefreshTokenService;
import com.innowise.service.UserCredentialService;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.LocalDateTime;

@Service
@RequiredArgsConstructor
@Slf4j
public class AuthenticationServiceImpl implements AuthenticationService {
    private static final String ACCESS_TOKEN_TYPE = "access_token";
    private static final String REFRESH_TOKEN_TYPE = "refresh_token";

    private final JwtService  jwtService;
    private final RefreshTokenService refreshTokenService;
    private final UserCredentialService  userCredentialService;

    @Override
    @Transactional
    public void register(UserRegistrationDto userRegistrationDto) {
        userCredentialService.saveUserCredential(userRegistrationDto);
    }

    @Override
    @Transactional
    public LoginResponseDto login(LoginRequestDto loginRequestDto) {
        UserCredential user = userCredentialService.findUserCredential(loginRequestDto);

        String accessToken = jwtService.generateAccessToken(user);
        String refreshToken = jwtService.generateRefreshToken(user);

        refreshTokenService.save(refreshToken, user);
        return new  LoginResponseDto(accessToken, refreshToken);
    }

    @Override
    public RefreshTokenResponseDto refreshToken(RefreshTokenRequestDto request) {
        String login = jwtService.extractLogin(request.refreshToken());

        UserCredential user = userCredentialService.findUserCredentialByLogin(login);
        RefreshToken userRefreshToken = refreshTokenService.findRefreshTokeByToken(request.refreshToken());

        if (userRefreshToken.isRevoked()) {
            throw new TokenRevokedException("Refresh token has been revoked");
        }
        if (userRefreshToken.getExpiresTime().isBefore(LocalDateTime.now())) {
            refreshTokenService.revokeToken(request.refreshToken());
            throw new TokenExpiredException("Refresh token has expired");
        }

        String accessToken = jwtService.generateAccessToken(user);

        return new RefreshTokenResponseDto(accessToken, request.refreshToken());
    }

    @Override
    public ValidateTokenResponseDto validateToken(ValidateTokenRequestDto request) {
        String token = request.token();
        Long userId = jwtService.extractUserId(token);
        String login = jwtService.extractLogin(token);
        String tokenType = jwtService.extractTokenType(token);

        UserCredential user = userCredentialService.findUserCredentialByLogin(login);

        boolean isValid = false;

        if (ACCESS_TOKEN_TYPE.equals(tokenType)) {
            isValid = jwtService.isValidAccessToken(token, user);

        } else if (REFRESH_TOKEN_TYPE.equals(tokenType)) {
            isValid = jwtService.isValidRefreshToken(token, user)
                    && !refreshTokenService.isTokenRevoked(user.getId(), token);

        } else {
            throw new InvalidTokenException("Unknown token type: " + tokenType);
        }

        return new ValidateTokenResponseDto(isValid, userId, tokenType);
    }
}