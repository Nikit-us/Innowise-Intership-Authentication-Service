package com.innowise.service.impl;

import com.innowise.model.UserCredential;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.io.Decoders;
import io.jsonwebtoken.security.Keys;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.test.util.ReflectionTestUtils;

import javax.crypto.SecretKey;
import java.util.Date;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assertions.assertAll;

@ExtendWith(MockitoExtension.class)
class JwtServiceTest {

    @InjectMocks
    private JwtService jwtService;

    private final String secretKey = "DA2uRbFxnRZ8BzoakTng8Yc2MLTNnB7GiYw8j8ReIls=";
    private final long accessTokenExpirationTime = 1000 * 60 * 15;
    private final long refreshTokenExpirationTime = 1000 * 60 * 60 * 24 * 7;
    private UserCredential userCredential;

    @BeforeEach
    void setUp() {
        ReflectionTestUtils.setField(jwtService, "secretKey", secretKey);
        ReflectionTestUtils.setField(jwtService, "accessTokenExpirationTime", accessTokenExpirationTime);
        ReflectionTestUtils.setField(jwtService, "refreshTokenExpirationTime", refreshTokenExpirationTime);

        userCredential = new UserCredential();
        userCredential.setLogin("testuser");
        userCredential.setUserId(1L);
    }

    @Test
    void generateAccessToken_shouldCreateValidToken() {
        String token = jwtService.generateAccessToken(userCredential);

        assertThat(token).isNotNull().isNotBlank();
        String extractedLogin = jwtService.extractLogin(token);
        String tokenType = jwtService.getTokenType(token);

        assertAll(
                () -> assertThat(extractedLogin).isEqualTo("testuser"),
                () -> assertThat(tokenType).isEqualTo("access_token")
        );
    }

    @Test
    void generateRefreshToken_shouldCreateValidToken() {
        String token = jwtService.generateRefreshToken(userCredential);

        assertThat(token).isNotNull().isNotBlank();
        String extractedLogin = jwtService.extractLogin(token);
        String tokenType = jwtService.getTokenType(token);

        assertAll(
                () -> assertThat(extractedLogin).isEqualTo("testuser"),
                () -> assertThat(tokenType).isEqualTo("refresh_token")
        );
    }

    @Test
    void isValidAccessToken_whenTokenIsValid_shouldReturnTrue() {
        String token = jwtService.generateAccessToken(userCredential);

        boolean isValid = jwtService.isValidAccessToken(token, userCredential);

        assertThat(isValid).isTrue();
    }

    @Test
    void isValidRefreshToken_whenTokenIsValid_shouldReturnTrue() {
        String token = jwtService.generateRefreshToken(userCredential);

        boolean isValid = jwtService.isValidRefreshToken(token, userCredential);

        assertThat(isValid).isTrue();
    }

    @Test
    void isValidToken_whenTokenIsExpired_shouldReturnFalse() {
        SecretKey key = Keys.hmacShaKeyFor(Decoders.BASE64.decode(secretKey));
        String expiredToken = Jwts.builder()
                .claim("type", "access_token")
                .subject("testuser")
                .issuedAt(new Date(System.currentTimeMillis() - 20000))
                .expiration(new Date(System.currentTimeMillis() - 10000))
                .signWith(key, Jwts.SIG.HS256)
                .compact();

        boolean isValid = jwtService.isValidAccessToken(expiredToken, userCredential);

        assertThat(isValid).isFalse();
    }

    @Test
    void isValidToken_whenUsernameDoesNotMatch_shouldReturnFalse() {
        String token = jwtService.generateAccessToken(userCredential);
        UserCredential anotherUser = new UserCredential();
        anotherUser.setLogin("anotherUser");

        boolean isValid = jwtService.isValidAccessToken(token, anotherUser);

        assertThat(isValid).isFalse();
    }

    @Test
    void isValidToken_whenTokenTypeIsIncorrect_shouldReturnFalse() {
        String refreshToken = jwtService.generateRefreshToken(userCredential);

        boolean isValid = jwtService.isValidAccessToken(refreshToken, userCredential);

        assertThat(isValid).isFalse();
    }

    @Test
    void extractLogin_shouldReturnCorrectUsername() {
        String token = jwtService.generateAccessToken(userCredential);

        String extractedLogin = jwtService.extractLogin(token);

        assertThat(extractedLogin).isEqualTo("testuser");
    }

    @Test
    void getTokenType_shouldReturnCorrectType() {
        String accessToken = jwtService.generateAccessToken(userCredential);
        String refreshToken = jwtService.generateRefreshToken(userCredential);

        assertAll(
                () -> assertThat(jwtService.getTokenType(accessToken)).isEqualTo("access_token"),
                () -> assertThat(jwtService.getTokenType(refreshToken)).isEqualTo("refresh_token")
        );
    }
}