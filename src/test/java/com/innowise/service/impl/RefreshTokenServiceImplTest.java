package com.innowise.service.impl;

import com.innowise.exception.InvalidTokenException;
import com.innowise.model.RefreshToken;
import com.innowise.model.UserCredential;
import com.innowise.repository.RefreshTokenRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.test.util.ReflectionTestUtils;

import java.time.LocalDateTime;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.AssertionsForClassTypes.assertThatThrownBy;
import static org.junit.jupiter.api.Assertions.assertAll;
import static org.mockito.Mockito.*;

@ExtendWith(MockitoExtension.class)
class RefreshTokenServiceImplTest {

    @Mock
    private RefreshTokenRepository refreshTokenRepository;

    @InjectMocks
    private RefreshTokenServiceImpl refreshTokenService;

    private UserCredential userCredential;
    private final String rawToken = "raw-refresh-token-string";

    @BeforeEach
    void setUp() {
        ReflectionTestUtils.setField(refreshTokenService, "expiryTime", 604800L); // 7 days in seconds

        userCredential = new UserCredential();
        userCredential.setId(1L);
        userCredential.setUserId(1L);
        userCredential.setLogin("testuser");
    }

    @Test
    void save_shouldRevokeOldAndSaveNewToken() {
        ArgumentCaptor<RefreshToken> refreshTokenCaptor = ArgumentCaptor.forClass(RefreshToken.class);

        refreshTokenService.save(rawToken, userCredential);

        verify(refreshTokenRepository, times(1)).revokeAllByUserId(1L);
        verify(refreshTokenRepository, times(1)).save(refreshTokenCaptor.capture());

        RefreshToken savedToken = refreshTokenCaptor.getValue();

        assertAll(
                () -> assertThat(savedToken.getUserId()).isEqualTo(1L),
                () -> assertThat(savedToken.getTokenHash()).isEqualTo(rawToken),
                () -> assertThat(savedToken.getExpiresTime()).isAfter(LocalDateTime.now()),
                () -> assertThat(savedToken.isRevoked()).isFalse()
        );
    }

    @Test
    void findRefreshTokenByToken_whenTokenExists_shouldReturnToken() {
        RefreshToken expectedToken = new RefreshToken();
        expectedToken.setId(1L);
        expectedToken.setUserId(1L);
        expectedToken.setTokenHash(rawToken);
        expectedToken.setRevoked(false);
        expectedToken.setExpiresTime(LocalDateTime.now().plusDays(7));

        when(refreshTokenRepository.findByTokenHash(rawToken)).thenReturn(Optional.of(expectedToken));

        RefreshToken result = refreshTokenService.findRefreshTokeByToken(rawToken);

        assertAll(
                () -> assertThat(result).isNotNull(),
                () -> assertThat(result.getTokenHash()).isEqualTo(rawToken),
                () -> assertThat(result.getUserId()).isEqualTo(1L)
        );
    }

    @Test
    void findRefreshTokenByToken_whenTokenNotExists_shouldThrowException() {
        when(refreshTokenRepository.findByTokenHash(rawToken)).thenReturn(Optional.empty());

        assertThatThrownBy(() -> refreshTokenService.findRefreshTokeByToken(rawToken))
                .isInstanceOf(InvalidTokenException.class)
                .hasMessage("Invalid refresh token");
    }

    @Test
    void revokeToken_shouldCallRepositoryWithToken() {
        refreshTokenService.revokeToken(rawToken);

        verify(refreshTokenRepository, times(1)).revokeByTokenHash(rawToken);
    }

    @Test
    void isTokenRevoked_whenTokenIsRevokedInDb_shouldReturnTrue() {
        RefreshToken tokenEntity = new RefreshToken();
        tokenEntity.setRevoked(true);
        when(refreshTokenRepository.findByTokenHash(rawToken)).thenReturn(Optional.of(tokenEntity));

        boolean isRevoked = refreshTokenService.isTokenRevoked(1L, rawToken);

        assertThat(isRevoked).isTrue();
    }

    @Test
    void isTokenRevoked_whenTokenIsNotRevokedInDb_shouldReturnFalse() {
        RefreshToken tokenEntity = new RefreshToken();
        tokenEntity.setRevoked(false);
        when(refreshTokenRepository.findByTokenHash(rawToken)).thenReturn(Optional.of(tokenEntity));

        boolean isRevoked = refreshTokenService.isTokenRevoked(1L, rawToken);

        assertThat(isRevoked).isFalse();
    }

    @Test
    void isTokenRevoked_whenTokenNotFoundInDb_shouldReturnTrue() {
        when(refreshTokenRepository.findByTokenHash(rawToken)).thenReturn(Optional.empty());

        boolean isRevoked = refreshTokenService.isTokenRevoked(1L, rawToken);

        assertThat(isRevoked).isTrue();
    }
}