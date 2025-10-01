package com.innowise.service.impl;

import com.innowise.model.UserCredentialDetail;
import com.innowise.repository.RefreshTokenRepository;
import io.jsonwebtoken.Claims;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.io.Decoders;
import io.jsonwebtoken.security.Keys;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.stereotype.Service;

import javax.crypto.SecretKey;
import java.util.Date;
import java.util.Map;
import java.util.function.Function;

@Service
@RequiredArgsConstructor
@Slf4j
public class JwtService {
    private static final String TOKEN_TYPE_CLAIM = "type";
    private static final String ACCESS_TOKEN_TYPE = "access_token";
    private static final String REFRESH_TOKEN_TYPE = "refresh_token";

    @Value("${security.jwt.secret}")
    private String secretKey;

    @Value("${security.jwt.access_token_expiration}")
    private long accessTokenExpirationTime;

    @Value("${security.jwt.refresh_token_expiration}")
    private long refreshTokenExpirationTime;

    private final RefreshTokenRepository refreshTokenRepository;

    private SecretKey getSigningKey() {
        byte[] keyBytes = Decoders.BASE64.decode(secretKey);
        return Keys.hmacShaKeyFor(keyBytes);
    }

    public String generateAccessToken(UserCredentialDetail user) {
        return generateToken(ACCESS_TOKEN_TYPE, user, accessTokenExpirationTime);
    }

    public String generateRefreshToken(UserCredentialDetail user) {
        return generateToken(REFRESH_TOKEN_TYPE, user, refreshTokenExpirationTime);
    }

    private String generateToken(String tokenType, UserCredentialDetail user, long expiryTime) {
        Map<String, Object> claims = Map.of(TOKEN_TYPE_CLAIM, tokenType);

        return Jwts.builder()
                .claims(claims)
                .subject(user.getUsername())
                .issuedAt(new Date())
                .expiration(new Date(System.currentTimeMillis() + expiryTime))
                .signWith(getSigningKey(), Jwts.SIG.HS256)
                .compact();
    }

    public String extractLogin(String token) {
        return extractClaim(token, Claims::getSubject);
    }

    public String getTokenType(String token) {
        return extractClaim(token, claims -> claims.get(TOKEN_TYPE_CLAIM, String.class));
    }

    public boolean isValidAccessToken(String token, UserDetails user) {
        return isValidToken(token, user, ACCESS_TOKEN_TYPE);
    }

    public boolean isValidRefreshToken(String token, UserDetails user) {
        return isValidToken(token, user, REFRESH_TOKEN_TYPE);
    }

    public boolean isValidToken(String token, UserDetails user, String expectedType) {
        try {
            String userLogin = extractLogin(token);
            String tokenType = getTokenType(token);

            return user.getUsername().equals(userLogin)
                    && expectedType.equals(tokenType)
                    && !isTokenExpired(token);
        } catch (Exception e) {
            log.warn("Token validation failed: {}", e.getMessage());
            return false;
        }
    }

    private boolean isTokenExpired(String token) {
        return extractExpiration(token).before(new Date());
    }

    private Date extractExpiration(String token) {
        return extractClaim(token, Claims::getExpiration);
    }

    private <T> T extractClaim(String token, Function<Claims, T> claimsResolver) {
        Claims claims = extractAllClaims(token);
        return claimsResolver.apply(claims);
    }

    private Claims extractAllClaims(String token) {
        return Jwts.parser()
                .verifyWith(getSigningKey())
                .build()
                .parseSignedClaims(token)
                .getPayload();
    }
}
