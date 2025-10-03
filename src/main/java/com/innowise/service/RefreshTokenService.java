package com.innowise.service;

import com.innowise.model.RefreshToken;
import com.innowise.model.UserCredential;

public interface RefreshTokenService {
    void save(String token, UserCredential userCredential);
    RefreshToken findRefreshTokeByToken(String token);
    void revokeToken(String token);
    boolean isTokenRevoked(Long userId, String token);
}
