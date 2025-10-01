package com.innowise.service.impl;

import com.innowise.dto.request.LoginRequestDto;
import com.innowise.dto.request.RefreshTokenRequestDto;
import com.innowise.dto.request.UserRegistrationDto;
import com.innowise.dto.request.ValidateTokenRequestDto;
import com.innowise.dto.response.LoginResponseDto;
import com.innowise.dto.response.RefreshTokenResponseDto;
import com.innowise.dto.response.ValidateTokenResponseDto;
import com.innowise.exception.InvalidTokenException;
import com.innowise.exception.UserAlreadyExistsException;
import com.innowise.mapper.UserCredentialMapper;
import com.innowise.model.UserCredential;
import com.innowise.model.UserCredentialDetail;
import com.innowise.repository.UserCredentialRepository;
import com.innowise.service.AuthenticationService;
import com.innowise.service.RefreshTokenService;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
@RequiredArgsConstructor
@Slf4j
public class AuthenticationServiceImpl implements AuthenticationService {
    private final PasswordEncoder passwordEncoder;
    private final UserCredentialRepository userCredentialRepository;
    private final UserCredentialMapper userCredentialMapper;
    private final AuthenticationManager authenticationManager;
    private final JwtService jwtService;
    private final RefreshTokenService refreshTokenService;

    private static final String ACCESS_TOKEN_TYPE = "access_token";
    private static final String REFRESH_TOKEN_TYPE = "refresh_token";

    @Override
    @Transactional
    public void register(UserRegistrationDto userRegistrationDto) {
        validateUserDoesNotExist(userRegistrationDto);

        UserCredential userCredential = userCredentialMapper.toEntity(
                userRegistrationDto,
                passwordEncoder
        );
        userCredentialRepository.save(userCredential);

        log.info("User registered successfully: {}", userRegistrationDto.login());
    }

    @Override
    @Transactional
    public LoginResponseDto login(LoginRequestDto loginRequestDto) {
        authenticateUser(loginRequestDto);
        UserCredential user = findUserByLogin(loginRequestDto.login());
        UserCredentialDetail userDetails = new UserCredentialDetail(user);

        String accessToken = jwtService.generateAccessToken(userDetails);
        String refreshToken = refreshTokenService.createRefreshToken(user.getId(), userDetails);

        return new LoginResponseDto(accessToken, refreshToken);
    }

    @Override
    public RefreshTokenResponseDto refreshToken(RefreshTokenRequestDto request) {
        String refreshToken = request.refreshToken();
        String login = extractLogin(refreshToken);
        UserCredential user = findUserByLogin(login);
        UserCredentialDetail userDetails = new UserCredentialDetail(user);

        String newAccessToken = jwtService.generateAccessToken(userDetails);
        return new RefreshTokenResponseDto(newAccessToken, refreshToken);
    }

    @Override
    public ValidateTokenResponseDto validateToken(ValidateTokenRequestDto request) {
        String token = request.token();
        String login = jwtService.extractLogin(token);
        String tokenType = jwtService.getTokenType(token);

        UserCredential user = findUserByLogin(login);
        UserCredentialDetail userDetails = new UserCredentialDetail(user);

        boolean isValid = false;
        if(tokenType.equals(ACCESS_TOKEN_TYPE)) {
            isValid = jwtService.isValidToken(token, userDetails, tokenType);
        }
        if (tokenType.equals(REFRESH_TOKEN_TYPE)) {
            isValid = !refreshTokenService.isTokenRevoked(token) && jwtService.isValidToken(token, userDetails, tokenType);
        }
        return new ValidateTokenResponseDto(isValid, token);
    }

    private void validateUserDoesNotExist(UserRegistrationDto dto) {
        if (userCredentialRepository.existsByLogin(dto.login())) {
            throw new UserAlreadyExistsException("User with login already exists: " + dto.login());
        }
        if (userCredentialRepository.existsByUserId(dto.userId())) {
            throw new UserAlreadyExistsException("User with ID already exists: " + dto.userId());
        }
    }

    private void authenticateUser(LoginRequestDto loginRequestDto) {
        authenticationManager.authenticate(
                new UsernamePasswordAuthenticationToken(
                        loginRequestDto.login(),
                        loginRequestDto.password()
                )
        );
    }

    private UserCredential findUserByLogin(String login) {
        return userCredentialRepository.findByLogin(login)
                .orElseThrow(() -> new UsernameNotFoundException(
                        "User not found with login: " + login
                ));
    }

    private String extractLogin(String refreshToken) {
        String login = jwtService.extractLogin(refreshToken);
        UserCredential user = findUserByLogin(login);
        UserCredentialDetail userDetails = new UserCredentialDetail(user);

        if (!jwtService.isValidRefreshToken(refreshToken, userDetails) || refreshTokenService.isTokenRevoked(refreshToken)) {
            throw new InvalidTokenException("Invalid or expired refresh token");
        }

        return login;
    }
}