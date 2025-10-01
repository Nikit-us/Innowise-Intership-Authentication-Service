package com.innowise.service.impl;

import com.innowise.model.RefreshToken;
import com.innowise.model.UserCredential;
import com.innowise.model.UserCredentialDetail;
import com.innowise.repository.RefreshTokenRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.test.util.ReflectionTestUtils;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.HexFormat;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assertions.assertAll;
import static org.mockito.Mockito.*;

@ExtendWith(MockitoExtension.class)
class RefreshTokenServiceImplTest {

    @Mock
    private RefreshTokenRepository refreshTokenRepository;
    @Mock
    private JwtService jwtService;
    @InjectMocks
    private RefreshTokenServiceImpl refreshTokenService;

    private UserCredentialDetail userDetails;
    private final String rawToken = "raw-refresh-token-string";
    private String hashedToken;

    @BeforeEach
    void setUp() throws Exception {
        ReflectionTestUtils.setField(refreshTokenService, "expiryTime", 604800000L); // 7 дней
        userDetails = new UserCredentialDetail(new UserCredential());
        hashedToken = HexFormat.of()
                .formatHex(MessageDigest.getInstance("SHA-256")
                        .digest(rawToken.getBytes(StandardCharsets.UTF_8)));
    }

    @Test
    void createRefreshToken_shouldRevokeOldAndSaveNewHashedToken() {
        when(jwtService.generateRefreshToken(userDetails)).thenReturn(rawToken);
        ArgumentCaptor<RefreshToken> refreshTokenCaptor = ArgumentCaptor.forClass(RefreshToken.class);

        String createdToken = refreshTokenService.createRefreshToken(1L, userDetails);

        assertThat(createdToken).isEqualTo(rawToken);

        verify(refreshTokenRepository, times(1)).revokeAllByUserId(1L);
        verify(refreshTokenRepository, times(1)).save(refreshTokenCaptor.capture());
        RefreshToken savedToken = refreshTokenCaptor.getValue();

        assertAll(
                () ->  assertThat(savedToken.getUserId()).isEqualTo(1L),
                () -> assertThat(savedToken.getTokenHash()).isEqualTo(hashedToken),
                () -> assertThat(savedToken.isRevoked()).isFalse()
        );
    }

    @Test
    void revokeToken_shouldCallRepositoryWithHashedToken() {
        refreshTokenService.revokeToken(rawToken);
        verify(refreshTokenRepository, times(1)).revokeByTokenHash(hashedToken);
    }

    @Test
    void isTokenRevoked_whenTokenIsRevokedInDb_shouldReturnTrue() {
        RefreshToken tokenEntity = new RefreshToken();
        tokenEntity.setRevoked(true);
        when(refreshTokenRepository.findByTokenHash(hashedToken)).thenReturn(Optional.of(tokenEntity));

        boolean isRevoked = refreshTokenService.isTokenRevoked(rawToken);

        assertThat(isRevoked).isTrue();
    }

    @Test
    void isTokenRevoked_whenTokenIsNotRevokedInDb_shouldReturnFalse() {
        RefreshToken tokenEntity = new RefreshToken();
        tokenEntity.setRevoked(false);
        when(refreshTokenRepository.findByTokenHash(hashedToken)).thenReturn(Optional.of(tokenEntity));

        boolean isRevoked = refreshTokenService.isTokenRevoked(rawToken);

        assertThat(isRevoked).isFalse();
    }

    @Test
    void isTokenRevoked_whenTokenNotFoundInDb_shouldReturnTrue() {
        when(refreshTokenRepository.findByTokenHash(hashedToken)).thenReturn(Optional.empty());

        boolean isRevoked = refreshTokenService.isTokenRevoked(rawToken);

        assertThat(isRevoked).isTrue();
    }
}