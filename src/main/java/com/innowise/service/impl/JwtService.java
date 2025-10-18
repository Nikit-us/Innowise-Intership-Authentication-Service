package com.innowise.service.impl;

import com.innowise.model.UserCredential;
import io.jsonwebtoken.Claims;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.io.Decoders;
import io.jsonwebtoken.security.Keys;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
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
    private static final String USER_ID_CLAIM = "userId";
    private static final String ACCESS_TOKEN_TYPE = "access_token";
    private static final String REFRESH_TOKEN_TYPE = "refresh_token";
    private static final String SERVICE_TOKEN_TYPE = "service_token";

    @Value("${security.jwt.secret}")
    private String secretKey;

    @Value("${security.jwt.access_token_expiration}")
    private long accessTokenExpirationTime;

    @Value("${security.jwt.refresh_token_expiration}")
    private long refreshTokenExpirationTime;

    @Value("${security.jwt.service_token_expiration}")
    private long serviceTokenExpirationTime;

    private SecretKey getSigningKey() {
        byte[] keyBytes = Decoders.BASE64.decode(secretKey);
        return Keys.hmacShaKeyFor(keyBytes);
    }

    public String generateAccessToken(UserCredential user) {
        return generateToken(ACCESS_TOKEN_TYPE, user, accessTokenExpirationTime);
    }

    public String generateRefreshToken(UserCredential user) {
        return generateToken(REFRESH_TOKEN_TYPE, user, refreshTokenExpirationTime);
    }

    private String generateToken(String tokenType, UserCredential user, long expiryTime) {
        Map<String, Object> claims = Map.of(
                TOKEN_TYPE_CLAIM, tokenType,
                USER_ID_CLAIM, user.getUserId());

        return Jwts.builder()
                .claims(claims)
                .subject(user.getLogin())
                .issuedAt(new Date())
                .expiration(new Date(System.currentTimeMillis() + expiryTime))
                .signWith(getSigningKey(), Jwts.SIG.HS256)
                .compact();
    }

    public String generateServiceToken() {
        Map<String, Object> claims = Map.of(
                TOKEN_TYPE_CLAIM, SERVICE_TOKEN_TYPE,
                "service", "auth-service");

        return Jwts.builder()
                .claims(claims)
                .subject("auth-service")
                .issuedAt(new Date())
                .expiration(new Date(System.currentTimeMillis() + serviceTokenExpirationTime))
                .signWith(getSigningKey(), Jwts.SIG.HS256)
                .compact();
    }

    public boolean isValidServiceToken(String token) {
        try {
            String tokenType = extractTokenType(token);
            return SERVICE_TOKEN_TYPE.equals(tokenType) && !isTokenExpired(token);
        } catch (Exception e) {
            log.warn("Service token validation failed: {}", e.getMessage());
            return false;
        }
    }

    public String extractLogin(String token) {
        return extractClaim(token, Claims::getSubject);
    }

    public String extractTokenType(String token) {
        return extractClaim(token, claims -> claims.get(TOKEN_TYPE_CLAIM, String.class));
    }

    public Long extractUserId(String token) {
        return extractClaim(token, claims -> claims.get(USER_ID_CLAIM, Long.class));
    }

    public boolean isValidAccessToken(String token, UserCredential user) {
        return isValidToken(token, user, ACCESS_TOKEN_TYPE);
    }

    public boolean isValidRefreshToken(String token, UserCredential user) {
        return isValidToken(token, user, REFRESH_TOKEN_TYPE);
    }

    public boolean isValidToken(String token, UserCredential user, String expectedType) {
        try {
            String userLogin = extractLogin(token);
            String tokenType = extractTokenType(token);

            return user.getLogin().equals(userLogin)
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
