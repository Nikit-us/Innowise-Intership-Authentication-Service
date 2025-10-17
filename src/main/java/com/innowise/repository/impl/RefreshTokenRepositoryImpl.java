package com.innowise.repository.impl;

import com.innowise.model.RefreshToken;
import com.innowise.repository.RefreshTokenRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.dao.EmptyResultDataAccessException;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Repository;

import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.List;
import java.util.Optional;

@Repository
@RequiredArgsConstructor
public class RefreshTokenRepositoryImpl implements RefreshTokenRepository {
    private final JdbcTemplate jdbcTemplate;

    @Override
    public int save(RefreshToken refreshToken) {
        return jdbcTemplate.update(
                SQL.INSERT,
                refreshToken.getUserId(),
                refreshToken.getTokenHash(),
                refreshToken.getExpiresTime()
        );
    }

    @Override
    public Optional<RefreshToken> findByTokenHash(String tokenHash) {
        try {
            RefreshToken refreshToken = jdbcTemplate.queryForObject(
                    SQL.SELECT_BY_TOKEN_HASH,
                    RefreshTokenRepositoryImpl::createRefreshTokenObject,
                    tokenHash
            );
            return Optional.of(refreshToken);
        } catch (EmptyResultDataAccessException e) {
            return Optional.empty();
        }
    }

    @Override
    public List<RefreshToken> findByUserId(Long userId) {
        return jdbcTemplate.query(
                SQL.SELECT_BY_USER_ID,
                RefreshTokenRepositoryImpl::createRefreshTokenObject,
                userId
        );
    }

    @Override
    public List<RefreshToken> findActiveByUserId(Long userId) {
        return jdbcTemplate.query(
                SQL.SELECT_ACTIVE_BY_USER_ID,
                RefreshTokenRepositoryImpl::createRefreshTokenObject,
                userId
        );
    }

    @Override
    public int revokeByTokenHash(String tokenHash) {
        return jdbcTemplate.update(
                SQL.REVOKE_BY_TOKEN_HASH,
                tokenHash
        );
    }

    @Override
    public int revokeAllByUserId(Long userId) {
        return jdbcTemplate.update(
                SQL.REVOKE_ALL_BY_USER_ID,
                userId
        );
    }

    @Override
    public int deleteByUserId(Long userId) {
        return jdbcTemplate.update(
                SQL.DELETE_BY_USER_ID,
                userId
        );
    }

    @Override
    public boolean existsByTokenHash(String tokenHash) {
        Integer count = jdbcTemplate.queryForObject(
                SQL.EXISTS_BY_TOKEN_HASH,
                Integer.class,
                tokenHash
        );
        return count != null && count > 0;
    }

    @Override
    public void deleteAll() {
        jdbcTemplate.update(SQL.DELETE_ALL);
    }

    private static RefreshToken createRefreshTokenObject(ResultSet rs, int rowNum) throws SQLException {
        RefreshToken refreshToken = new RefreshToken();
        refreshToken.setId(rs.getLong("id"));
        refreshToken.setUserId(rs.getLong("user_id"));
        refreshToken.setTokenHash(rs.getString("token_hash"));
        refreshToken.setExpiresTime(rs.getTimestamp("expires_at").toLocalDateTime());
        refreshToken.setRevoked(rs.getBoolean("is_revoked"));
        refreshToken.setCreatedAt(rs.getTimestamp("created_at").toLocalDateTime());
        return refreshToken;
    }

    private static final class SQL {
        static final String INSERT = "INSERT INTO refresh_tokens (user_id, token_hash, expires_at) VALUES (?, ?, ?)";
        static final String SELECT_BY_TOKEN_HASH = "SELECT * FROM refresh_tokens WHERE token_hash = ?";
        static final String SELECT_BY_USER_ID = "SELECT * FROM refresh_tokens WHERE user_id = ?";
        static final String SELECT_ACTIVE_BY_USER_ID = "SELECT * FROM refresh_tokens WHERE user_id = ? AND is_revoked = false";
        static final String REVOKE_BY_TOKEN_HASH = "UPDATE refresh_tokens SET is_revoked = true WHERE token_hash = ?";
        static final String REVOKE_ALL_BY_USER_ID = "UPDATE refresh_tokens SET is_revoked = true WHERE user_id = ?";
        static final String DELETE_BY_USER_ID = "DELETE FROM refresh_tokens WHERE user_id = ?";
        static final String EXISTS_BY_TOKEN_HASH = "SELECT COUNT(*) FROM refresh_tokens WHERE token_hash = ?";
        static final String DELETE_ALL = "DELETE FROM refresh_tokens";
    }
}
