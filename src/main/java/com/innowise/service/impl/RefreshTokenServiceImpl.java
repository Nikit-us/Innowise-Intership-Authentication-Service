package com.innowise.service.impl;

import com.innowise.exception.InvalidTokenException;
import com.innowise.model.RefreshToken;
import com.innowise.model.UserCredential;
import com.innowise.repository.RefreshTokenRepository;
import com.innowise.service.RefreshTokenService;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.LocalDateTime;

@Service
@RequiredArgsConstructor
@Transactional
@Slf4j
public class RefreshTokenServiceImpl implements RefreshTokenService {

    @Value("${security.jwt.refresh_token_expiration}")
    private Long expiryTime;

    private final RefreshTokenRepository refreshTokenRepository;


    @Override
    public void save(String token, UserCredential userCredential) {
        refreshTokenRepository.revokeAllByUserId(userCredential.getId());
        RefreshToken refreshToken = new RefreshToken();
        refreshToken.setTokenHash(token);
        refreshToken.setExpiresTime(LocalDateTime.now().plusSeconds(expiryTime));
        refreshToken.setUserId(userCredential.getId());

        refreshTokenRepository.save(refreshToken);
    }

    @Override
    public RefreshToken findRefreshTokeByToken(String token) {
        return refreshTokenRepository.findByTokenHash(token)
                .orElseThrow(() -> new InvalidTokenException("Invalid refresh token"));
    }

    @Override
    public void revokeToken(String token) {
        refreshTokenRepository.revokeByTokenHash(token);
    }

    @Override
    public boolean isTokenRevoked(Long userId, String token) {
        return refreshTokenRepository.findByTokenHash(token)
                .map(RefreshToken::isRevoked)
                .orElse(true);
    }
}
