package com.innowise.service.impl;

import com.innowise.exception.TokenHashingException;
import com.innowise.model.RefreshToken;
import com.innowise.model.UserCredentialDetail;
import com.innowise.repository.RefreshTokenRepository;
import com.innowise.service.RefreshTokenService;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Duration;
import java.time.LocalDateTime;
import java.util.HexFormat;

@Service
@RequiredArgsConstructor
@Transactional
@Slf4j
public class RefreshTokenServiceImpl implements RefreshTokenService {

    @Value("${security.jwt.refresh_token_expiration}")
    private Long expiryTime;

    private final RefreshTokenRepository refreshTokenRepository;
    private final JwtService jwtService;

    @Override
    public String createRefreshToken(Long userId, UserCredentialDetail userDetails) {
        revokeAllRefreshTokens(userId);

        String refreshToken = jwtService.generateRefreshToken(userDetails);

        RefreshToken tokenEntity = new RefreshToken();
        tokenEntity.setUserId(userId);
        tokenEntity.setTokenHash(hashToken(refreshToken));
        tokenEntity.setExpiresTime(LocalDateTime.now().plus(Duration.ofMillis(expiryTime)));

        refreshTokenRepository.save(tokenEntity);
        return refreshToken;
    }

    @Override
    public void revokeAllRefreshTokens(Long userId) {
        refreshTokenRepository.revokeAllByUserId(userId);
    }

    @Override
    public void revokeToken(String token) {
        String tokenHash = hashToken(token);
        refreshTokenRepository.revokeByTokenHash(tokenHash);
    }

    @Override
    public boolean isTokenRevoked(String token) {
        String tokenHash = hashToken(token);
        return refreshTokenRepository.findByTokenHash(tokenHash)
                .map(RefreshToken::isRevoked)
                .orElse(true);
    }
    private String hashToken(String token) {
        try {
            return HexFormat.of()
                    .formatHex(MessageDigest.getInstance("SHA-256")
                            .digest(token.getBytes(StandardCharsets.UTF_8)));
        } catch (Exception e) {
            throw new TokenHashingException("Failed to hash token", e);
        }
    }
}
