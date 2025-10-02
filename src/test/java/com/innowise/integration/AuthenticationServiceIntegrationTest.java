package com.innowise.integration;


import com.fasterxml.jackson.databind.ObjectMapper;
import com.innowise.AbstractIntegrationTest;
import com.innowise.dto.request.LoginRequestDto;
import com.innowise.dto.request.RefreshTokenRequestDto;
import com.innowise.dto.request.UserRegistrationDto;
import com.innowise.dto.request.ValidateTokenRequestDto;
import com.innowise.dto.response.LoginResponseDto;
import com.innowise.dto.response.RefreshTokenResponseDto;
import com.innowise.model.UserCredential;
import com.innowise.repository.RefreshTokenRepository;
import com.innowise.repository.UserCredentialRepository;
import com.innowise.service.impl.JwtService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mindrot.jbcrypt.BCrypt;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

import static org.assertj.core.api.AssertionsForClassTypes.assertThat;
import static org.junit.jupiter.api.Assertions.assertAll;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

@SpringBootTest
@AutoConfigureMockMvc
class AuthenticationServiceIntegrationTest extends AbstractIntegrationTest {

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private ObjectMapper objectMapper;

    @Autowired
    private UserCredentialRepository userCredentialRepository;

    @Autowired
    private RefreshTokenRepository refreshTokenRepository;

    @Autowired
    private JwtService jwtService;

    @BeforeEach
    void setUp() {
        for (long i = 1L; i <= 10L; i++) {
            refreshTokenRepository.deleteByUserId(i);
        }
    }

    @Test
    void register_shouldCreateNewUser() throws Exception {
        UserRegistrationDto registrationDto = new UserRegistrationDto(
                1L,
                "testuser123",
                "password123"
        );

        mockMvc.perform(post("/api/v1/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(registrationDto)))
                .andExpect(status().isOk());

        assertAll(
                () -> assertTrue(userCredentialRepository.existsByLogin("testuser123")),
                () -> assertTrue(userCredentialRepository.existsByUserId(1L))
        );
    }

    @Test
    void register_shouldReturnConflict_whenUserAlreadyExists() throws Exception {
        UserRegistrationDto registrationDto = new UserRegistrationDto(
                2L,
                "existinguser",
                "password123"
        );

        mockMvc.perform(post("/api/v1/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(registrationDto)))
                .andExpect(status().isOk());

        mockMvc.perform(post("/api/v1/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(registrationDto)))
                .andExpect(status().isConflict())
                .andExpect(jsonPath("$.code").value("USER_ALREADY_EXISTS"))
                .andExpect(jsonPath("$.message").value("User with login 'existinguser' already exists"));
    }

    @Test
    void register_shouldReturnValidationError_whenDataInvalid() throws Exception {
        UserRegistrationDto invalidDto = new UserRegistrationDto(
                3L,
                "short",
                "pass"
        );

        mockMvc.perform(post("/api/v1/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(invalidDto)))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.code").value("VALIDATION_ERROR"))
                .andExpect(jsonPath("$.message").value("Validation failed"))
                .andExpect(jsonPath("$.errors").isArray())
                .andExpect(jsonPath("$.errors.length()").value(2))
                .andExpect(jsonPath("$.errors[?(@.field == 'login')].defaultMessage").value("Login must be at least 6 characters"))
                .andExpect(jsonPath("$.errors[?(@.field == 'password')].defaultMessage").value("Password must be at least 6 characters"));
    }

    @Test
    void login_shouldReturnTokens_whenCredentialsValid() throws Exception {
        createTestUser(4L, "loginuser", "password123");

        LoginRequestDto loginDto = new LoginRequestDto("loginuser", "password123");

        MvcResult result = mockMvc.perform(post("/api/v1/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(loginDto)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.accessToken").exists())
                .andExpect(jsonPath("$.refreshToken").exists())
                .andReturn();

        LoginResponseDto response = objectMapper.readValue(
                result.getResponse().getContentAsString(),
                LoginResponseDto.class
        );

        assertAll(
                () -> assertThat(response.accessToken()).isNotNull(),
                () -> assertThat(response.refreshToken()).isNotNull(),
                () -> assertThat(jwtService.extractLogin(response.accessToken())).isEqualTo("loginuser"),
                () -> assertThat(jwtService.extractTokenType(response.accessToken())).isEqualTo("access_token"),
                () -> assertThat(jwtService.extractTokenType(response.refreshToken())).isEqualTo("refresh_token")
        );
    }

    @Test
    void login_shouldReturnUnauthorized_whenCredentialsInvalid() throws Exception {
        createTestUser(5L, "testuser", "password123");

        LoginRequestDto loginDto = new LoginRequestDto("testuser", "wrongpassword");

        mockMvc.perform(post("/api/v1/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(loginDto)))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.code").value("INVALID_CREDENTIALS"))
                .andExpect(jsonPath("$.message").value("Invalid login or password"));
    }

    @Test
    void login_shouldReturnUnauthorized_whenUserNotFound() throws Exception {
        LoginRequestDto loginDto = new LoginRequestDto("nonexistent", "password123");

        mockMvc.perform(post("/api/v1/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(loginDto)))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.code").value("INVALID_CREDENTIALS"));
    }

    @Test
    void refreshToken_shouldReturnNewAccessToken() throws Exception {
        Long userId = 6L;
        String login = "refreshuser";
        createTestUser(userId, login, "password123");

        LoginRequestDto loginDto = new LoginRequestDto(login, "password123");

        MvcResult loginResult = mockMvc.perform(post("/api/v1/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(loginDto)))
                .andExpect(status().isOk())
                .andReturn();

        LoginResponseDto loginResponse = objectMapper.readValue(
                loginResult.getResponse().getContentAsString(),
                LoginResponseDto.class
        );

        RefreshTokenRequestDto refreshRequest = new RefreshTokenRequestDto(loginResponse.refreshToken());

        MvcResult refreshResult = mockMvc.perform(post("/api/v1/auth/refresh")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(refreshRequest)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.accessToken").exists())
                .andExpect(jsonPath("$.refreshToken").value(loginResponse.refreshToken()))
                .andReturn();

        RefreshTokenResponseDto refreshResponse = objectMapper.readValue(
                refreshResult.getResponse().getContentAsString(),
                RefreshTokenResponseDto.class
        );

        assertAll(
                () -> assertThat(refreshResponse.accessToken()).isNotBlank(),
                () -> assertThat(refreshResponse.refreshToken()).isEqualTo(loginResponse.refreshToken()),
                () -> assertThat(jwtService.extractLogin(refreshResponse.accessToken())).isEqualTo(login),
                () -> assertThat(jwtService.extractTokenType(refreshResponse.accessToken())).isEqualTo("access_token"),
                () -> assertThat(jwtService.isValidAccessToken(refreshResponse.accessToken(),
                        userCredentialRepository.findByLogin(login).orElseThrow())).isTrue()
        );
    }

    @Test
    void refreshToken_shouldReturnUnauthorized_whenTokenInvalid() throws Exception {
        RefreshTokenRequestDto invalidRequest = new RefreshTokenRequestDto("invalid-token");

        mockMvc.perform(post("/api/v1/auth/refresh")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(invalidRequest)))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.code").value("INVALID_TOKEN"));
    }

    @Test
    void validateToken_shouldReturnTrueAndUserId_forValidAccessToken() throws Exception {
        Long userId = 7L;
        String login = "validateuser";
        createTestUser(userId, login, "password123");

        LoginRequestDto loginDto = new LoginRequestDto(login, "password123");

        MvcResult loginResult = mockMvc.perform(post("/api/v1/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(loginDto)))
                .andExpect(status().isOk())
                .andReturn();

        LoginResponseDto loginResponse = objectMapper.readValue(
                loginResult.getResponse().getContentAsString(),
                LoginResponseDto.class
        );

        ValidateTokenRequestDto validateRequest = new ValidateTokenRequestDto(loginResponse.accessToken());

        mockMvc.perform(post("/api/v1/auth/validate")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(validateRequest)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.valid").value(true))
                .andExpect(jsonPath("$.userId").value(userId)); // Проверяем userId
    }

    @Test
    void validateToken_shouldReturnTrueAndUserId_forValidRefreshToken() throws Exception {
        Long userId = 8L;
        String login = "validaterefresh";
        createTestUser(userId, login, "password123");

        LoginRequestDto loginDto = new LoginRequestDto(login, "password123");

        MvcResult loginResult = mockMvc.perform(post("/api/v1/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(loginDto)))
                .andExpect(status().isOk())
                .andReturn();
        LoginResponseDto loginResponse = objectMapper.readValue(
                loginResult.getResponse().getContentAsString(),
                LoginResponseDto.class
        );

        ValidateTokenRequestDto validateRequest = new ValidateTokenRequestDto(loginResponse.refreshToken());
        mockMvc.perform(post("/api/v1/auth/validate")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(validateRequest)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.valid").value(true))
                .andExpect(jsonPath("$.userId").value(userId)); // Проверяем userId
    }

    @Test
    void validateToken_shouldReturnFalseAndUserId_forRevokedRefreshToken() throws Exception {
        Long userId = 9L;
        String login = "revokeduser";
        createTestUser(userId, login, "password123");

        LoginRequestDto loginDto = new LoginRequestDto(login, "password123");
        MvcResult loginResult = mockMvc.perform(post("/api/v1/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(loginDto)))
                .andExpect(status().isOk())
                .andReturn();

        LoginResponseDto loginResponse = objectMapper.readValue(
                loginResult.getResponse().getContentAsString(),
                LoginResponseDto.class
        );
        refreshTokenRepository.revokeByTokenHash(loginResponse.refreshToken());

        ValidateTokenRequestDto validateRequest = new ValidateTokenRequestDto(loginResponse.refreshToken());
        mockMvc.perform(post("/api/v1/auth/validate")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(validateRequest)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.valid").value(false))
                .andExpect(jsonPath("$.userId").value(userId)); // Проверяем userId
    }


    @Test
    void validateToken_shouldReturnUnauthorized_forInvalidToken() throws Exception {
        ValidateTokenRequestDto validateRequest = new ValidateTokenRequestDto("invalid-token");

        mockMvc.perform(post("/api/v1/auth/validate")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(validateRequest)))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.code").value("INVALID_TOKEN"));
    }

    @Test
    void register_shouldReturnBadRequest_whenLoginIsBlank() throws Exception {
        UserRegistrationDto invalidDto = new UserRegistrationDto(9L, "", "password123");

        mockMvc.perform(post("/api/v1/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(invalidDto)))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.code").value("VALIDATION_ERROR"));
    }

    @Test
    void register_shouldReturnBadRequest_whenPasswordIsBlank() throws Exception {
        UserRegistrationDto invalidDto = new UserRegistrationDto(10L, "validlogin", "");

        mockMvc.perform(post("/api/v1/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(invalidDto)))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.code").value("VALIDATION_ERROR"));
    }

    private void createTestUser(Long userId, String login, String password) {
        UserCredential user = new UserCredential();
        user.setUserId(userId);
        user.setLogin(login);
        user.setPasswordHash(BCrypt.hashpw(password, BCrypt.gensalt()));
        user.setActive(true);
        userCredentialRepository.save(user);
    }
}