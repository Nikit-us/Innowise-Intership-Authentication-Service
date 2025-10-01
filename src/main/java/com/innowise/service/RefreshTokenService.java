package com.innowise.service;

import com.innowise.model.RefreshToken;
import com.innowise.model.UserCredentialDetail;

public interface RefreshTokenService {
    String createRefreshToken(Long userId, UserCredentialDetail userDetails);
    void revokeAllRefreshTokens(Long userId);
    void revokeToken(String token);
    boolean isTokenRevoked(String token);
}
