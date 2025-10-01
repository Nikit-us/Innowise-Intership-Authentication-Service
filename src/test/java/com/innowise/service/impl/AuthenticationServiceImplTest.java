package com.innowise.service.impl;

import com.innowise.dto.request.LoginRequestDto;
import com.innowise.dto.request.RefreshTokenRequestDto;
import com.innowise.dto.request.UserRegistrationDto;
import com.innowise.dto.request.ValidateTokenRequestDto;
import com.innowise.dto.response.LoginResponseDto;
import com.innowise.dto.response.RefreshTokenResponseDto;
import com.innowise.dto.response.ValidateTokenResponseDto;
import com.innowise.exception.InvalidCredentialsException;
import com.innowise.exception.InvalidTokenException;
import com.innowise.exception.TokenExpiredException;
import com.innowise.exception.TokenRevokedException;
import com.innowise.exception.UserAlreadyExistsException;
import com.innowise.model.RefreshToken;
import com.innowise.model.UserCredential;
import com.innowise.service.RefreshTokenService;
import com.innowise.service.UserCredentialService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.time.LocalDateTime;

import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.AssertionsForClassTypes.assertThat;
import static org.junit.jupiter.api.Assertions.assertAll;
import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.*;

@ExtendWith(MockitoExtension.class)
class AuthenticationServiceImplTest {

    @Mock
    private JwtService jwtService;
    @Mock
    private RefreshTokenService refreshTokenService;
    @Mock
    private UserCredentialService userCredentialService;

    @InjectMocks
    private AuthenticationServiceImpl authenticationService;

    private UserRegistrationDto userRegistrationDto;
    private UserCredential userCredential;

    @BeforeEach
    void setUp() {
        userRegistrationDto = new UserRegistrationDto(1L, "testuser", "password123");

        userCredential = new UserCredential();
        userCredential.setId(1L);
        userCredential.setUserId(1L);
        userCredential.setLogin("testuser");
        userCredential.setPasswordHash("hashedPassword");
        userCredential.setActive(true);
    }

    @Test
    void register_whenNewUser_shouldSaveUserSuccessfully() {
        doNothing().when(userCredentialService).saveUserCredential(userRegistrationDto);

        assertDoesNotThrow(() -> authenticationService.register(userRegistrationDto));

        verify(userCredentialService, times(1)).saveUserCredential(userRegistrationDto);
    }

    @Test
    void register_whenUserLoginExists_shouldThrowUserAlreadyExistsException() {
        doThrow(new UserAlreadyExistsException("User with login 'testuser' already exists"))
                .when(userCredentialService).saveUserCredential(userRegistrationDto);

        assertThatThrownBy(() -> authenticationService.register(userRegistrationDto))
                .isInstanceOf(UserAlreadyExistsException.class)
                .hasMessageContaining("testuser");

        verify(userCredentialService, times(1)).saveUserCredential(userRegistrationDto);
    }

    @Test
    void login_whenCredentialsValid_shouldReturnTokens() {
        LoginRequestDto loginRequestDto = new LoginRequestDto("testuser", "password123");
        String accessToken = "access-token";
        String refreshToken = "refresh-token";

        when(userCredentialService.findUserCredential(loginRequestDto)).thenReturn(userCredential);
        when(jwtService.generateAccessToken(userCredential)).thenReturn(accessToken);
        when(jwtService.generateRefreshToken(userCredential)).thenReturn(refreshToken);
        doNothing().when(refreshTokenService).save(refreshToken, userCredential);

        LoginResponseDto response = authenticationService.login(loginRequestDto);

        assertAll(
                () -> assertThat(response).isNotNull(),
                () -> assertThat(response.accessToken()).isEqualTo(accessToken),
                () -> assertThat(response.refreshToken()).isEqualTo(refreshToken)
        );
        verify(refreshTokenService, times(1)).save(refreshToken, userCredential);
    }

    @Test
    void login_whenCredentialsInvalid_shouldThrowInvalidCredentialsException() {
        LoginRequestDto loginRequestDto = new LoginRequestDto("testuser", "wrongpassword");

        when(userCredentialService.findUserCredential(loginRequestDto))
                .thenThrow(new InvalidCredentialsException("Invalid login or password"));

        assertThatThrownBy(() -> authenticationService.login(loginRequestDto))
                .isInstanceOf(InvalidCredentialsException.class)
                .hasMessage("Invalid login or password");

        verify(jwtService, never()).generateAccessToken(any());
        verify(refreshTokenService, never()).save(any(), any());
    }

    @Test
    void refreshToken_whenValid_shouldReturnNewAccessToken() {
        String refreshToken = "valid-refresh-token";
        String newAccessToken = "new-access-token";
        RefreshTokenRequestDto request = new RefreshTokenRequestDto(refreshToken);

        RefreshToken storedToken = new RefreshToken();
        storedToken.setRevoked(false);
        storedToken.setExpiresTime(LocalDateTime.now().plusDays(7));

        when(jwtService.extractLogin(refreshToken)).thenReturn("testuser");
        when(userCredentialService.findUserCredentialByLogin("testuser")).thenReturn(userCredential);
        when(refreshTokenService.findRefreshTokeByToken(refreshToken)).thenReturn(storedToken);
        when(jwtService.generateAccessToken(userCredential)).thenReturn(newAccessToken);

        RefreshTokenResponseDto response = authenticationService.refreshToken(request);

        assertAll(
                () -> assertThat(response).isNotNull(),
                () -> assertThat(response.accessToken()).isEqualTo(newAccessToken),
                () -> assertThat(response.refreshToken()).isEqualTo(refreshToken)
        );
    }

    @Test
    void refreshToken_whenTokenIsRevoked_shouldThrowException() {
        String revokedToken = "revoked-refresh-token";
        RefreshTokenRequestDto request = new RefreshTokenRequestDto(revokedToken);

        RefreshToken storedToken = new RefreshToken();
        storedToken.setRevoked(true);

        when(jwtService.extractLogin(revokedToken)).thenReturn("testuser");
        when(userCredentialService.findUserCredentialByLogin("testuser")).thenReturn(userCredential);
        when(refreshTokenService.findRefreshTokeByToken(revokedToken)).thenReturn(storedToken);

        assertThatThrownBy(() -> authenticationService.refreshToken(request))
                .isInstanceOf(TokenRevokedException.class)
                .hasMessage("Refresh token has been revoked");

        verify(jwtService, never()).generateAccessToken(any());
    }

    @Test
    void refreshToken_whenTokenIsExpired_shouldThrowException() {
        String expiredToken = "expired-refresh-token";
        RefreshTokenRequestDto request = new RefreshTokenRequestDto(expiredToken);

        RefreshToken storedToken = new RefreshToken();
        storedToken.setRevoked(false);
        storedToken.setExpiresTime(LocalDateTime.now().minusDays(1));

        when(jwtService.extractLogin(expiredToken)).thenReturn("testuser");
        when(userCredentialService.findUserCredentialByLogin("testuser")).thenReturn(userCredential);
        when(refreshTokenService.findRefreshTokeByToken(expiredToken)).thenReturn(storedToken);

        assertThatThrownBy(() -> authenticationService.refreshToken(request))
                .isInstanceOf(TokenExpiredException.class)
                .hasMessage("Refresh token has expired");

        verify(refreshTokenService, times(1)).revokeToken(expiredToken);
        verify(jwtService, never()).generateAccessToken(any());
    }

    @Test
    void validateToken_whenValidAccessToken_shouldReturnValidResponse() {
        String accessToken = "valid-access-token";
        ValidateTokenRequestDto request = new ValidateTokenRequestDto(accessToken);

        when(jwtService.extractLogin(accessToken)).thenReturn("testuser");
        when(jwtService.getTokenType(accessToken)).thenReturn("access_token");
        when(userCredentialService.findUserCredentialByLogin("testuser")).thenReturn(userCredential);
        when(jwtService.isValidAccessToken(accessToken, userCredential)).thenReturn(true);

        ValidateTokenResponseDto response = authenticationService.validateToken(request);

        assertAll(
                () -> assertThat(response.valid()).isTrue(),
                () -> assertThat(response.login()).isEqualTo(accessToken)
        );
    }

    @Test
    void validateToken_whenValidAndNotRevokedRefreshToken_shouldReturnValidResponse() {
        String refreshToken = "valid-refresh-token";
        ValidateTokenRequestDto request = new ValidateTokenRequestDto(refreshToken);

        when(jwtService.extractLogin(refreshToken)).thenReturn("testuser");
        when(jwtService.getTokenType(refreshToken)).thenReturn("refresh_token");
        when(userCredentialService.findUserCredentialByLogin("testuser")).thenReturn(userCredential);
        when(jwtService.isValidRefreshToken(refreshToken, userCredential)).thenReturn(true);
        when(refreshTokenService.isTokenRevoked(userCredential.getId(), refreshToken)).thenReturn(false);

        ValidateTokenResponseDto response = authenticationService.validateToken(request);

        assertThat(response.valid()).isTrue();
    }

    @Test
    void validateToken_whenTokenIsRevoked_shouldReturnInvalidResponse() {
        String revokedToken = "revoked-refresh-token";
        ValidateTokenRequestDto request = new ValidateTokenRequestDto(revokedToken);

        when(jwtService.extractLogin(revokedToken)).thenReturn("testuser");
        when(jwtService.getTokenType(revokedToken)).thenReturn("refresh_token");
        when(userCredentialService.findUserCredentialByLogin("testuser")).thenReturn(userCredential);
        when(jwtService.isValidRefreshToken(revokedToken, userCredential)).thenReturn(true);
        when(refreshTokenService.isTokenRevoked(userCredential.getId(), revokedToken)).thenReturn(true);

        ValidateTokenResponseDto response = authenticationService.validateToken(request);

        assertThat(response.valid()).isFalse();
    }

    @Test
    void validateToken_whenUnknownTokenType_shouldThrowException() {
        String unknownToken = "unknown-type-token";
        ValidateTokenRequestDto request = new ValidateTokenRequestDto(unknownToken);

        when(jwtService.extractLogin(unknownToken)).thenReturn("testuser");
        when(jwtService.getTokenType(unknownToken)).thenReturn("unknown_type");
        when(userCredentialService.findUserCredentialByLogin("testuser")).thenReturn(userCredential);

        assertThatThrownBy(() -> authenticationService.validateToken(request))
                .isInstanceOf(InvalidTokenException.class)
                .hasMessage("Unknown token type: unknown_type");
    }
}