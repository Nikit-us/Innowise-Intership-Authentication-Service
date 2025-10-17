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
import com.innowise.exception.InvalidCredentialsException;
import com.innowise.exception.InvalidTokenException;
import com.innowise.exception.RegistrationFailedException;
import com.innowise.exception.TokenExpiredException;
import com.innowise.exception.TokenRevokedException;
import com.innowise.exception.UserAlreadyExistsException;
import com.innowise.feing.UserServiceClient;
import com.innowise.mapper.RegistrationMapper;
import com.innowise.model.RefreshToken;
import com.innowise.model.UserCredential;
import com.innowise.service.RefreshTokenService;
import com.innowise.service.UserCredentialService;
import feign.FeignException;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.time.LocalDate;
import java.time.LocalDateTime;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.AssertionsForClassTypes.assertThatThrownBy;
import static org.junit.jupiter.api.Assertions.assertAll;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.doNothing;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class AuthenticationServiceImplTest {

    @Mock
    private JwtService jwtService;
    @Mock
    private RefreshTokenService refreshTokenService;
    @Mock
    private UserCredentialService userCredentialService;
    @Mock
    private RegistrationMapper registrationMapper;
    @Mock
    private UserServiceClient userServiceClient;

    @InjectMocks
    private AuthenticationServiceImpl authenticationService;

    private static final String ACCESS_TOKEN_TYPE = "access_token";
    private static final String REFRESH_TOKEN_TYPE = "refresh_token";

    private RegistrationDto registrationDto;
    private UserCreateDto userCreateDto;
    private UserResponseDto userResponseDto;
    private UserCredentialDto userCredentialDto;
    private UserCredential userCredential;

    @BeforeEach
    void setUp() {
        registrationDto = new RegistrationDto(
                "Test",
                "User",
                LocalDate.of(1990, 1, 1),
                "test@example.com",
                "testuser",
                "password123"
        );

        userCreateDto = new UserCreateDto(
                "Test",
                "User",
                LocalDate.of(1990, 1, 1),
                "test@example.com"
        );

        userResponseDto = new UserResponseDto(
                1L,
                "Test",
                "User",
                LocalDate.of(1990, 1, 1),
                "test@example.com"
        );

        userCredentialDto = new UserCredentialDto(1L, "testuser", "password123");

        userCredential = new UserCredential();
        userCredential.setId(1L);
        userCredential.setUserId(1L);
        userCredential.setLogin("testuser");
        userCredential.setPasswordHash("hashedPassword");
        userCredential.setActive(true);
    }

    @Test
    void register_whenNewUser_shouldSaveUserSuccessfully() {
        when(registrationMapper.toUserCreateDto(registrationDto)).thenReturn(userCreateDto);
        when(userServiceClient.createUser(userCreateDto)).thenReturn(userResponseDto);
        when(registrationMapper.toUserCredentialDto(userResponseDto.id(), registrationDto)).thenReturn(userCredentialDto);
        doNothing().when(userCredentialService).saveUserCredential(userCredentialDto);

        UserResponseDto response = authenticationService.register(registrationDto);

        assertAll(
                () -> assertThat(response).isNotNull(),
                () -> assertThat(response.id()).isEqualTo(userResponseDto.id())
        );
        verify(userServiceClient, times(1)).createUser(userCreateDto);
        verify(userCredentialService, times(1)).saveUserCredential(userCredentialDto);
        verify(userServiceClient, never()).deleteUser(anyLong());
    }

    @Test
    void register_whenUserServiceClientFails_shouldThrowRegistrationFailedException() {
        when(registrationMapper.toUserCreateDto(registrationDto)).thenReturn(userCreateDto);
        when(userServiceClient.createUser(userCreateDto))
                .thenThrow(FeignException.InternalServerError.class);

        assertThatThrownBy(() -> authenticationService.register(registrationDto))
                .isInstanceOf(RegistrationFailedException.class);

        verify(userServiceClient, times(1)).createUser(userCreateDto);
        verify(userCredentialService, never()).saveUserCredential(any());
        verify(userServiceClient, never()).deleteUser(anyLong());
    }

    @Test
    void register_whenUserCredentialSaveFails_shouldCallDeleteUserAndThrowRegistrationFailedException() {
        when(registrationMapper.toUserCreateDto(registrationDto)).thenReturn(userCreateDto);
        when(userServiceClient.createUser(userCreateDto)).thenReturn(userResponseDto);
        when(registrationMapper.toUserCredentialDto(userResponseDto.id(), registrationDto)).thenReturn(userCredentialDto);
        doThrow(new UserAlreadyExistsException("login already exists"))
                .when(userCredentialService).saveUserCredential(userCredentialDto);
        doNothing().when(userServiceClient).deleteUser(userResponseDto.id());

        assertThatThrownBy(() -> authenticationService.register(registrationDto))
                .isInstanceOf(RegistrationFailedException.class);

        verify(userServiceClient, times(1)).createUser(userCreateDto);
        verify(userCredentialService, times(1)).saveUserCredential(userCredentialDto);
        verify(userServiceClient, times(1)).deleteUser(userResponseDto.id());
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
        verify(refreshTokenService, never()).revokeToken(anyString());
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
        Long userId = userCredential.getUserId();
        ValidateTokenRequestDto request = new ValidateTokenRequestDto(accessToken);

        when(jwtService.extractUserId(accessToken)).thenReturn(userId);
        when(jwtService.extractLogin(accessToken)).thenReturn("testuser");
        when(jwtService.extractTokenType(accessToken)).thenReturn(ACCESS_TOKEN_TYPE);
        when(userCredentialService.findUserCredentialByLogin("testuser")).thenReturn(userCredential);
        when(jwtService.isValidAccessToken(accessToken, userCredential)).thenReturn(true);

        ValidateTokenResponseDto response = authenticationService.validateToken(request);

        assertAll(
                () -> assertThat(response.valid()).isTrue(),
                () -> assertThat(response.userId()).isEqualTo(userId),
                () -> assertThat(response.tokenType()).isEqualTo(ACCESS_TOKEN_TYPE)
        );
        verify(refreshTokenService, never()).isTokenRevoked(any(), any());
    }

    @Test
    void validateToken_whenInvalidAccessToken_shouldReturnInvalidResponse() {
        String invalidAccessToken = "invalid-access-token";
        Long userId = userCredential.getUserId();
        ValidateTokenRequestDto request = new ValidateTokenRequestDto(invalidAccessToken);

        when(jwtService.extractUserId(invalidAccessToken)).thenReturn(userId);
        when(jwtService.extractLogin(invalidAccessToken)).thenReturn("testuser");
        when(jwtService.extractTokenType(invalidAccessToken)).thenReturn(ACCESS_TOKEN_TYPE);
        when(userCredentialService.findUserCredentialByLogin("testuser")).thenReturn(userCredential);
        when(jwtService.isValidAccessToken(invalidAccessToken, userCredential)).thenReturn(false);

        ValidateTokenResponseDto response = authenticationService.validateToken(request);

        assertAll(
                () -> assertThat(response.valid()).isFalse(),
                () -> assertThat(response.userId()).isEqualTo(userId),
                () -> assertThat(response.tokenType()).isEqualTo(ACCESS_TOKEN_TYPE)
        );
        verify(refreshTokenService, never()).isTokenRevoked(any(), any());
    }

    @Test
    void validateToken_whenValidAndNotRevokedRefreshToken_shouldReturnValidResponse() {
        String refreshToken = "valid-refresh-token";
        Long userId = userCredential.getUserId();
        ValidateTokenRequestDto request = new ValidateTokenRequestDto(refreshToken);

        when(jwtService.extractUserId(refreshToken)).thenReturn(userId);
        when(jwtService.extractLogin(refreshToken)).thenReturn("testuser");
        when(jwtService.extractTokenType(refreshToken)).thenReturn(REFRESH_TOKEN_TYPE);
        when(userCredentialService.findUserCredentialByLogin("testuser")).thenReturn(userCredential);
        when(jwtService.isValidRefreshToken(refreshToken, userCredential)).thenReturn(true);
        when(refreshTokenService.isTokenRevoked(userId, refreshToken)).thenReturn(false);

        ValidateTokenResponseDto response = authenticationService.validateToken(request);

        assertAll(
                () -> assertThat(response.valid()).isTrue(),
                () -> assertThat(response.userId()).isEqualTo(userId),
                () -> assertThat(response.tokenType()).isEqualTo(REFRESH_TOKEN_TYPE)
        );
    }

    @Test
    void validateToken_whenTokenIsRevoked_shouldReturnInvalidResponse() {
        String revokedRefreshToken = "revoked-refresh-token";
        Long userId = userCredential.getUserId();
        ValidateTokenRequestDto request = new ValidateTokenRequestDto(revokedRefreshToken);

        when(jwtService.extractUserId(revokedRefreshToken)).thenReturn(userId);
        when(jwtService.extractLogin(revokedRefreshToken)).thenReturn("testuser");
        when(jwtService.extractTokenType(revokedRefreshToken)).thenReturn(REFRESH_TOKEN_TYPE);
        when(userCredentialService.findUserCredentialByLogin("testuser")).thenReturn(userCredential);
        when(jwtService.isValidRefreshToken(revokedRefreshToken, userCredential)).thenReturn(true);
        when(refreshTokenService.isTokenRevoked(userId, revokedRefreshToken)).thenReturn(true);

        ValidateTokenResponseDto response = authenticationService.validateToken(request);

        assertAll(
                () -> assertThat(response.valid()).isFalse(),
                () -> assertThat(response.userId()).isEqualTo(userId),
                () -> assertThat(response.tokenType()).isEqualTo(REFRESH_TOKEN_TYPE)
        );
    }

    @Test
    void validateToken_whenInvalidRefreshToken_shouldReturnInvalidResponse() {
        String invalidRefreshToken = "invalid-refresh-token";
        Long userId = userCredential.getUserId();
        ValidateTokenRequestDto request = new ValidateTokenRequestDto(invalidRefreshToken);

        when(jwtService.extractUserId(invalidRefreshToken)).thenReturn(userId);
        when(jwtService.extractLogin(invalidRefreshToken)).thenReturn("testuser");
        when(jwtService.extractTokenType(invalidRefreshToken)).thenReturn(REFRESH_TOKEN_TYPE);
        when(userCredentialService.findUserCredentialByLogin("testuser")).thenReturn(userCredential);
        when(jwtService.isValidRefreshToken(invalidRefreshToken, userCredential)).thenReturn(false);

        ValidateTokenResponseDto response = authenticationService.validateToken(request);

        assertAll(
                () -> assertThat(response.valid()).isFalse(),
                () -> assertThat(response.userId()).isEqualTo(userId),
                () -> assertThat(response.tokenType()).isEqualTo(REFRESH_TOKEN_TYPE)
        );
        verify(refreshTokenService, never()).isTokenRevoked(any(), any());
    }

    @Test
    void validateToken_whenUnknownTokenType_shouldThrowException() {
        String unknownToken = "unknown-type-token";
        Long userId = userCredential.getUserId();
        String unknownType = "unknown_type";
        ValidateTokenRequestDto request = new ValidateTokenRequestDto(unknownToken);

        when(jwtService.extractUserId(unknownToken)).thenReturn(userId);
        when(jwtService.extractLogin(unknownToken)).thenReturn("testuser");
        when(jwtService.extractTokenType(unknownToken)).thenReturn(unknownType);
        when(userCredentialService.findUserCredentialByLogin("testuser")).thenReturn(userCredential);

        assertThatThrownBy(() -> authenticationService.validateToken(request))
                .isInstanceOf(InvalidTokenException.class)
                .hasMessage("Unknown token type: " + unknownType);
    }
}