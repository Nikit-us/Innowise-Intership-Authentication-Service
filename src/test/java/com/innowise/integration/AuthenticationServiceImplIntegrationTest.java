package com.innowise.integration;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.github.tomakehurst.wiremock.client.WireMock;
import com.innowise.AbstractIntegrationTest;
import com.innowise.dto.request.LoginRequestDto;
import com.innowise.dto.request.RefreshTokenRequestDto;
import com.innowise.dto.request.RegistrationDto;
import com.innowise.dto.request.ValidateTokenRequestDto;
import com.innowise.dto.response.LoginResponseDto;
import com.innowise.dto.response.RefreshTokenResponseDto;
import com.innowise.dto.response.UserResponseDto;
import com.innowise.dto.response.ValidateTokenResponseDto;
import com.innowise.exception.InvalidCredentialsException;
import com.innowise.exception.RegistrationFailedException;
import com.innowise.exception.TokenRevokedException;
import com.innowise.repository.RefreshTokenRepository;
import com.innowise.repository.UserCredentialRepository;
import com.innowise.service.AuthenticationService;
import com.innowise.service.RefreshTokenService;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.test.context.ActiveProfiles;
import org.testcontainers.junit.jupiter.Testcontainers;

import java.time.LocalDate;

import static com.github.tomakehurst.wiremock.client.WireMock.aResponse;
import static com.github.tomakehurst.wiremock.client.WireMock.delete;
import static com.github.tomakehurst.wiremock.client.WireMock.post;
import static com.github.tomakehurst.wiremock.client.WireMock.urlPathEqualTo;
import static com.github.tomakehurst.wiremock.client.WireMock.urlPathMatching;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.AssertionsForClassTypes.assertThatThrownBy;
import static org.junit.jupiter.api.Assertions.assertAll;

@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
@Testcontainers
@ActiveProfiles("test")
class AuthenticationServiceImplIntegrationTest extends AbstractIntegrationTest {

    @Autowired
    private AuthenticationService authenticationService;

    @Autowired
    private ObjectMapper objectMapper;

    @Autowired
    private RefreshTokenService refreshTokenService;

    @Autowired
    private UserCredentialRepository userCredentialRepository;

    @Autowired
    private RefreshTokenRepository refreshTokenRepository;

    private WireMock wireMock;

    private RegistrationDto registrationDto;
    private UserResponseDto userResponseDto;

    @BeforeEach
    void setUp() throws Exception {
        wireMock = new WireMock(wireMockServer.getHost(), wireMockServer.getPort());

        registrationDto = new RegistrationDto(
                "Nikita",
                "Karpenets",
                LocalDate.of(2000, 2, 8),
                "test@example.com",
                "testusr",
                "password123"
        );

        userResponseDto = new UserResponseDto(
                1L,
                "Nikita",
                "Karpenets",
                LocalDate.of(2000, 2, 8),
                "test@example.com"
        );

        wireMock.register(post(urlPathEqualTo("/"))
                .willReturn(aResponse()
                        .withStatus(HttpStatus.OK.value())
                        .withHeader("Content-Type", MediaType.APPLICATION_JSON_VALUE)
                        .withBody(objectMapper.writeValueAsString(userResponseDto))));

        wireMock.register(delete(urlPathMatching("/internal/1"))
                .willReturn(aResponse().withStatus(HttpStatus.NO_CONTENT.value())));
    }

    @AfterEach
    void tearDown() {
        wireMock.resetMappings();
        refreshTokenRepository.deleteAll();
        userCredentialRepository.deleteAll();
    }

    @Nested
    class RegisterUser {

        @Test
        void whenCalled_thenUserCreatedSuccessfully() {
            UserResponseDto result = authenticationService.register(registrationDto);

            assertAll(
                    () -> assertThat(result).isNotNull(),
                    () -> assertThat(result.id()).isEqualTo(userResponseDto.id()),
                    () -> assertThat(result.email()).isEqualTo(userResponseDto.email())
            );
        }

        @Test
        void whenUserServiceFails_thenThrowRegistrationFailedException() {
            wireMock.register(post(urlPathEqualTo("/"))
                    .willReturn(aResponse().withStatus(HttpStatus.INTERNAL_SERVER_ERROR.value())));

            assertThatThrownBy(() -> authenticationService.register(registrationDto))
                    .isInstanceOf(RegistrationFailedException.class)
                    .hasMessageContaining("Registration Failed");
        }
    }

    @Nested
    class Login{

        @Test
        void whenCredentialsValid_thenReturnTokens() {
            authenticationService.register(registrationDto);
            LoginRequestDto loginRequest = new LoginRequestDto("testusr", "password123");
            LoginResponseDto response = authenticationService.login(loginRequest);

            assertAll(
                    () -> assertThat(response).isNotNull(),
                    () -> assertThat(response.accessToken()).isNotBlank(),
                    () -> assertThat(response.refreshToken()).isNotBlank()
            );
        }

        @Test
        void whenCredentialsInvalid_thenThrowInvalidCredentialsException() {
            LoginRequestDto loginRequest = new LoginRequestDto("testusr", "wrongpass");

            assertThatThrownBy(() -> authenticationService.login(loginRequest))
                    .isInstanceOf(InvalidCredentialsException.class)
                    .hasMessageContaining("Invalid login or password");
        }
    }

    @Nested
    class RefreshToken {

        @Test
        void whenValid_thenReturnNewAccessToken() {
            authenticationService.register(registrationDto);
            LoginResponseDto loginResp = authenticationService.login(
                    new LoginRequestDto("testusr", "password123")
            );

            RefreshTokenRequestDto request = new RefreshTokenRequestDto(loginResp.refreshToken());
            RefreshTokenResponseDto response = authenticationService.refreshToken(request);

            assertAll(
                    () -> assertThat(response).isNotNull(),
                    () -> assertThat(response.accessToken()).isNotBlank(),
                    () -> assertThat(response.refreshToken()).isEqualTo(loginResp.refreshToken())
            );
        }

        @Test
        void whenRevoked_thenThrowTokenRevokedException() {
            authenticationService.register(registrationDto);
            LoginResponseDto loginResp = authenticationService.login(
                    new LoginRequestDto("testusr", "password123")
            );

            refreshTokenService.revokeToken(loginResp.refreshToken());

            RefreshTokenRequestDto request = new RefreshTokenRequestDto(loginResp.refreshToken());

            assertThatThrownBy(() -> authenticationService.refreshToken(request))
                    .isInstanceOf(TokenRevokedException.class)
                    .hasMessageContaining("revoked");
        }
    }

    @Nested
    class ValidateToken {

        @Test
        void whenAccessTokenValid_thenReturnValidResponse() {
            authenticationService.register(registrationDto);
            LoginResponseDto loginResp = authenticationService.login(
                    new LoginRequestDto("testusr", "password123")
            );

            ValidateTokenRequestDto request = new ValidateTokenRequestDto(loginResp.accessToken());
            ValidateTokenResponseDto response = authenticationService.validateToken(request);

            assertAll(
                    () -> assertThat(response).isNotNull(),
                    () -> assertThat(response.valid()).isTrue(),
                    () -> assertThat(response.tokenType()).isEqualTo("access_token")
            );
        }

        @Test
        void whenRefreshTokenRevoked_thenReturnInvalidResponse() {
            authenticationService.register(registrationDto);
            LoginResponseDto loginResp = authenticationService.login(
                    new LoginRequestDto("testusr", "password123")
            );

            refreshTokenService.revokeToken(loginResp.refreshToken());

            ValidateTokenRequestDto request = new ValidateTokenRequestDto(loginResp.refreshToken());
            ValidateTokenResponseDto response = authenticationService.validateToken(request);

            assertThat(response.valid()).isFalse();
        }
    }
}
