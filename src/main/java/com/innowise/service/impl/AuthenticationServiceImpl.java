package com.innowise.service.impl;

import com.innowise.dto.request.LoginRequestDto;
import com.innowise.dto.request.RefreshTokenRequestDto;
import com.innowise.dto.request.RegistrationDto;
import com.innowise.dto.request.UserCreateDto;
import com.innowise.dto.request.UserCredentialDto;
import com.innowise.dto.request.ValidateTokenRequestDto;
import com.innowise.dto.response.LoginResponseDto;
import com.innowise.dto.response.RefreshTokenResponseDto;
import com.innowise.dto.response.UserResponseDto;
import com.innowise.dto.response.ValidateTokenResponseDto;
import com.innowise.exception.InvalidTokenException;
import com.innowise.exception.RegistrationFailedException;
import com.innowise.exception.TokenExpiredException;
import com.innowise.exception.TokenRevokedException;
import com.innowise.feing.UserServiceClient;
import com.innowise.mapper.RegistrationMapper;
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
    private static final String SERVICE_TOKEN_TYPE = "service_token";

    private final JwtService  jwtService;
    private final RefreshTokenService refreshTokenService;
    private final UserCredentialService  userCredentialService;
    private final RegistrationMapper registrationMapper;
    private final UserServiceClient  userServiceClient;

    @Override
    @Transactional
    public UserResponseDto register(RegistrationDto registrationDto) {
        UserCreateDto userCreateDto = registrationMapper.toUserCreateDto(registrationDto);
        UserResponseDto userResponseDto = createUser(userCreateDto);
        saveUserCredential(registrationMapper.toUserCredentialDto(userResponseDto.id(), registrationDto));
        return userResponseDto;
    }

    private UserResponseDto createUser(UserCreateDto userCreateDto) {
        try {
            return userServiceClient.createUser(userCreateDto);
        } catch (RuntimeException e) {
            throw new RegistrationFailedException("Registration Failed", e);
        }
    }

    private void saveUserCredential(UserCredentialDto userCredentialDto) {
        try {
            userCredentialService.saveUserCredential(userCredentialDto);
        } catch (RuntimeException e) {
            userServiceClient.deleteUser(userCredentialDto.userId());
            throw new RegistrationFailedException(e.getMessage());
        }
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
        String tokenType = jwtService.extractTokenType(token);
        boolean isValid;

        if(SERVICE_TOKEN_TYPE.equals(tokenType)) {
            isValid = jwtService.isValidServiceToken(token);
            return new ValidateTokenResponseDto(isValid, null, tokenType);
        }

        Long userId = jwtService.extractUserId(token);
        String login = jwtService.extractLogin(token);


        UserCredential user = userCredentialService.findUserCredentialByLogin(login);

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