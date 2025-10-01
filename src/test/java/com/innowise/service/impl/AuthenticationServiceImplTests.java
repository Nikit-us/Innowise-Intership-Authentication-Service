package com.innowise.service.impl;

import com.innowise.dto.request.LoginRequestDto;
import com.innowise.dto.request.RefreshTokenRequestDto;
import com.innowise.dto.request.UserRegistrationDto;
import com.innowise.dto.request.ValidateTokenRequestDto;
import com.innowise.dto.response.RefreshTokenResponseDto;
import com.innowise.dto.response.ValidateTokenResponseDto;
import com.innowise.exception.InvalidTokenException;
import com.innowise.exception.UserAlreadyExistsException;
import com.innowise.mapper.UserCredentialMapper;
import com.innowise.model.UserCredential;
import com.innowise.model.UserCredentialDetail;
import com.innowise.repository.UserCredentialRepository;
import com.innowise.service.RefreshTokenService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.crypto.password.PasswordEncoder;

import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.AssertionsForClassTypes.assertThat;
import static org.junit.jupiter.api.Assertions.assertAll;
import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.*;

@ExtendWith(MockitoExtension.class)
class AuthenticationServiceImplTests {
    @Mock
    private PasswordEncoder passwordEncoder;
    @Mock
    private UserCredentialRepository userCredentialRepository;
    @Mock
    private UserCredentialMapper userCredentialMapper;
    @Mock
    private AuthenticationManager authenticationManager;
    @Mock
    private JwtService jwtService;
    @Mock
    private RefreshTokenService refreshTokenService;

    @InjectMocks
    private AuthenticationServiceImpl authenticationService;

    private UserRegistrationDto userRegistrationDto;
    private UserCredential userCredential;

    @BeforeEach
    void setUp() {
        userRegistrationDto = new UserRegistrationDto(1L, "testuser", "password123");
        userCredential = new UserCredential();
        userCredential.setUserId(1L);
        userCredential.setLogin("testuser");
        userCredential.setPasswordHash("hashedPassword");
    }

    @Test
    void register_whenNewUser_shouldSaveUserSuccessfully() {
        when(userCredentialRepository.existsByLogin(userRegistrationDto.login())).thenReturn(false);
        when(userCredentialRepository.existsByUserId(userRegistrationDto.userId())).thenReturn(false);
        when(userCredentialMapper.toEntity(any(UserRegistrationDto.class), any(PasswordEncoder.class)))
                .thenReturn(userCredential);

        assertDoesNotThrow(() -> authenticationService.register(userRegistrationDto));

        verify(userCredentialRepository, times(1)).save(userCredential);
    }

    @Test
    void register_whenUserLoginExists_shouldThrowUserAlreadyExistsException() {
        when(userCredentialRepository.existsByLogin(userRegistrationDto.login())).thenReturn(true);

        assertThatThrownBy(() -> authenticationService.register(userRegistrationDto))
                .isInstanceOf(UserAlreadyExistsException.class)
                .hasMessage("User with login already exists: " + userRegistrationDto.login());

        verify(userCredentialRepository, never()).save(any());
    }

    @Test
    void login_whenBadCredentials_shouldThrowBadCredentialsException() {
        LoginRequestDto loginRequestDto = new LoginRequestDto("testuser", "wrongpassword");
        when(authenticationManager.authenticate(any()))
                .thenThrow(new BadCredentialsException("Invalid credentials"));

        assertThatThrownBy(() -> authenticationService.login(loginRequestDto))
                .isInstanceOf(BadCredentialsException.class);

        verify(jwtService, never()).generateAccessToken(any());
        verify(refreshTokenService, never()).createRefreshToken(any(), any());
    }

    @Test
    void refreshToken_whenValid_shouldReturnNewAccessToken() {
        String refreshToken = "valid-refresh-token";
        RefreshTokenRequestDto request = new RefreshTokenRequestDto(refreshToken);
        UserCredential user = new UserCredential();
        user.setId(1L);
        user.setLogin("testuser");

        when(jwtService.extractLogin(refreshToken)).thenReturn("testuser");
        when(userCredentialRepository.findByLogin("testuser")).thenReturn(Optional.of(user));
        when(jwtService.isValidRefreshToken(eq(refreshToken), any(UserCredentialDetail.class))).thenReturn(true);
        when(refreshTokenService.isTokenRevoked(refreshToken)).thenReturn(false);
        when(jwtService.generateAccessToken(any(UserCredentialDetail.class))).thenReturn("new-access-token");

        RefreshTokenResponseDto response = authenticationService.refreshToken(request);

        assertAll(
                () -> assertThat(response).isNotNull(),
                () -> assertThat(response.accessToken()).isEqualTo("new-access-token"),
                () -> assertThat(response.refreshToken()).isEqualTo(refreshToken)
        );
    }

    @Test
    void refreshToken_whenTokenIsInvalid_shouldThrowException() {
        String invalidToken = "invalid-refresh-token";
        RefreshTokenRequestDto request = new RefreshTokenRequestDto(invalidToken);
        UserCredential user = new UserCredential();
        user.setLogin("testuser");

        when(jwtService.extractLogin(invalidToken)).thenReturn("testuser");
        when(userCredentialRepository.findByLogin("testuser")).thenReturn(Optional.of(user));
        when(jwtService.isValidRefreshToken(eq(invalidToken), any(UserCredentialDetail.class))).thenReturn(false);

        assertThatThrownBy(() -> authenticationService.refreshToken(request))
                .isInstanceOf(InvalidTokenException.class)
                .hasMessage("Invalid or expired refresh token");
    }

    @Test
    void validateToken_whenValidAccessToken_shouldReturnValidResponse() {
        String accessToken = "valid-access-token";
        ValidateTokenRequestDto request = new ValidateTokenRequestDto(accessToken);
        UserCredential user = new UserCredential();
        user.setLogin("testuser");

        when(jwtService.extractLogin(accessToken)).thenReturn("testuser");
        when(jwtService.getTokenType(accessToken)).thenReturn("access_token");
        when(userCredentialRepository.findByLogin("testuser")).thenReturn(Optional.of(user));
        when(jwtService.isValidToken(eq(accessToken), any(UserCredentialDetail.class), eq("access_token"))).thenReturn(true);

        ValidateTokenResponseDto response = authenticationService.validateToken(request);

        assertThat(response.valid()).isTrue();
    }

    @Test
    void validateToken_whenValidAndNotRevokedRefreshToken_shouldReturnValidResponse() {
        String refreshToken = "valid-refresh-token";
        ValidateTokenRequestDto request = new ValidateTokenRequestDto(refreshToken);
        UserCredential user = new UserCredential();
        user.setLogin("testuser");

        when(jwtService.extractLogin(refreshToken)).thenReturn("testuser");
        when(jwtService.getTokenType(refreshToken)).thenReturn("refresh_token");
        when(userCredentialRepository.findByLogin("testuser")).thenReturn(Optional.of(user));
        when(refreshTokenService.isTokenRevoked(refreshToken)).thenReturn(false);
        when(jwtService.isValidToken(eq(refreshToken), any(UserCredentialDetail.class), eq("refresh_token"))).thenReturn(true);

        ValidateTokenResponseDto response = authenticationService.validateToken(request);

        assertThat(response.valid()).isTrue();
    }

    @Test
    void validateToken_whenTokenIsRevoked_shouldReturnInvalidResponse() {
        String revokedToken = "revoked-refresh-token";
        ValidateTokenRequestDto request = new ValidateTokenRequestDto(revokedToken);
        UserCredential user = new UserCredential();
        user.setLogin("testuser");

        when(jwtService.extractLogin(revokedToken)).thenReturn("testuser");
        when(jwtService.getTokenType(revokedToken)).thenReturn("refresh_token");
        when(userCredentialRepository.findByLogin("testuser")).thenReturn(Optional.of(user));
        when(refreshTokenService.isTokenRevoked(revokedToken)).thenReturn(true); // Токен отозван

        ValidateTokenResponseDto response = authenticationService.validateToken(request);

        assertThat(response.valid()).isFalse();
    }
}