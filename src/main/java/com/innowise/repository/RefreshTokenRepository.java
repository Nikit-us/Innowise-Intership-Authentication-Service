package com.innowise.repository;

import com.innowise.model.RefreshToken;

import java.util.List;
import java.util.Optional;

public interface RefreshTokenRepository {
    int save(RefreshToken refreshToken);

    Optional<RefreshToken> findByTokenHash(String tokenHash);
    List<RefreshToken> findByUserId(Long userId);
    List<RefreshToken> findActiveByUserId(Long userId);

    int revokeByTokenHash(String tokenHash);
    int revokeAllByUserId(Long userId);
    int deleteByUserId(Long userId);

    boolean existsByTokenHash(String tokenHash);

    void deleteAll();
}
