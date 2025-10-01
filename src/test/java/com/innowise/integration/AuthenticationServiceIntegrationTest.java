package com.innowise.integration;


import com.fasterxml.jackson.databind.ObjectMapper;
import com.innowise.AbstractIntegrationTest;
import com.innowise.dto.request.LoginRequestDto;
import com.innowise.dto.request.LogoutRequestDto;
import com.innowise.dto.request.RefreshTokenRequestDto;
import com.innowise.dto.request.UserRegistrationDto;
import com.innowise.dto.request.ValidateTokenRequestDto;
import com.innowise.dto.response.LoginResponseDto;
import com.innowise.model.UserCredential;
import com.innowise.repository.RefreshTokenRepository;
import com.innowise.repository.UserCredentialRepository;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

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
    private PasswordEncoder passwordEncoder;

    @AfterEach
    void tearDown() {
        refreshTokenRepository.deleteByUserId(1L);
        refreshTokenRepository.deleteByUserId(2L);
        refreshTokenRepository.deleteByUserId(3L);
        refreshTokenRepository.deleteByUserId(4L);
        refreshTokenRepository.deleteByUserId(5L);
        refreshTokenRepository.deleteByUserId(6L);
        refreshTokenRepository.deleteByUserId(7L);
        refreshTokenRepository.deleteByUserId(8L);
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
                .content(objectMapper.writeValueAsString(registrationDto)));

        mockMvc.perform(post("/api/v1/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(registrationDto)))
                .andExpect(status().isConflict())
                .andExpect(jsonPath("$.code").value("USER_ALREADY_EXISTS"));
    }

    @Test
    void login_shouldReturnTokens_whenCredentialsValid() throws Exception {
        createTestUser(3L, "loginuser", "password123");

        LoginRequestDto loginDto = new LoginRequestDto("loginuser", "password123");

        mockMvc.perform(post("/api/v1/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(loginDto)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.accessToken").exists())
                .andExpect(jsonPath("$.refreshToken").exists());
    }

    @Test
    void login_shouldReturnUnauthorized_whenCredentialsInvalid() throws Exception {
        createTestUser(4L, "testuser", "password123");

        LoginRequestDto loginDto = new LoginRequestDto("testuser", "wrongpassword");

        mockMvc.perform(post("/api/v1/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(loginDto)))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.code").value("INVALID_CREDENTIALS"));
    }

    @Test
    void refreshToken_shouldReturnNewAccessToken() throws Exception {
        createTestUser(5L, "refreshuser", "password123");

        LoginRequestDto loginDto = new LoginRequestDto("refreshuser", "password123");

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

        mockMvc.perform(post("/api/v1/auth/refresh")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(refreshRequest)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.accessToken").exists())
                .andExpect(jsonPath("$.refreshToken").value(loginResponse.refreshToken()));
    }

    @Test
    void validateToken_shouldReturnTrue_forValidAccessToken() throws Exception {
        createTestUser(6L, "validateuser", "password123");

        LoginRequestDto loginDto = new LoginRequestDto("validateuser", "password123");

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
                .andExpect(jsonPath("$.valid").value(true));
    }

    @Test
    void logout_shouldRevokeRefreshToken() throws Exception {
        createTestUser(7L, "logoutuser", "password123");

        LoginRequestDto loginDto = new LoginRequestDto("logoutuser", "password123");

        MvcResult loginResult = mockMvc.perform(post("/api/v1/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(loginDto)))
                .andExpect(status().isOk())
                .andReturn();

        LoginResponseDto loginResponse = objectMapper.readValue(
                loginResult.getResponse().getContentAsString(),
                LoginResponseDto.class
        );

        LogoutRequestDto logoutRequest = new LogoutRequestDto(loginResponse.refreshToken());

        mockMvc.perform(post("/api/v1/auth/logout")
                        .header("Authorization", "Bearer " + loginResponse.accessToken())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(logoutRequest)))
                .andExpect(status().isOk());

        RefreshTokenRequestDto refreshRequest = new RefreshTokenRequestDto(loginResponse.refreshToken());

        mockMvc.perform(post("/api/v1/auth/refresh")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(refreshRequest)))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void register_shouldReturnValidationError_whenDataInvalid() throws Exception {
        UserRegistrationDto invalidDto = new UserRegistrationDto(
                8L,
                "short",
                "pass"
        );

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
        user.setPasswordHash(passwordEncoder.encode(password));
        user.setActive(true);
        userCredentialRepository.save(user);
    }
}