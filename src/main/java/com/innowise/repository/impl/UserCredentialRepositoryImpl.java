package com.innowise.repository.impl;

import com.innowise.model.UserCredential;
import com.innowise.repository.UserCredentialRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.dao.EmptyResultDataAccessException;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Repository;

import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.Optional;

@Repository
@RequiredArgsConstructor
public class UserCredentialRepositoryImpl implements UserCredentialRepository {
    private final JdbcTemplate jdbcTemplate;

    @Override
    public int save(UserCredential userCredential) {
        return jdbcTemplate.update(
                SQL.INSERT,
                userCredential.getUserId(),
                userCredential.getLogin(),
                userCredential.getPasswordHash()
        );
    }

    @Override
    public Optional<UserCredential> findByLogin(String login) {
        try {
            UserCredential userCredential = jdbcTemplate.queryForObject(
                    SQL.SELECT_BY_LOGIN,
                    UserCredentialRepositoryImpl::createUserCredentialObject,
                    login
            );
            return Optional.of(userCredential);
        } catch (EmptyResultDataAccessException e) {
            return Optional.empty();
        }
    }

    @Override
    public Optional<UserCredential> findByUserId(Long userId) {
        try {
            UserCredential userCredential = jdbcTemplate.queryForObject(
                    SQL.SELECT_BY_USER_ID,
                    UserCredentialRepositoryImpl::createUserCredentialObject,
                    userId
            );
            return Optional.of(userCredential);
        } catch (EmptyResultDataAccessException e) {
            return Optional.empty();
        }
    }

    @Override
    public int updatePasswordHash(Long userId, String passwordHash) {
        return jdbcTemplate.update(
                SQL.UPDATE_PASSWORD_HASH,
                passwordHash,
                userId
        );
    }

    @Override
    public int updateIsActive(Long userId, boolean isActive) {
        return jdbcTemplate.update(
                SQL.UPDATE_IS_ACTIVE,
                isActive,
                userId
        );
    }

    @Override
    public boolean existsByLogin(String login) {
        Integer count = jdbcTemplate.queryForObject(
                SQL.EXISTS_BY_LOGIN,
                Integer.class,
                login
        );
        return count != null && count > 0;
    }

    @Override
    public boolean existsByUserId(Long userId) {
        Integer count = jdbcTemplate.queryForObject(
                SQL.EXISTS_BY_USER_ID,
                Integer.class,
                userId
        );
        return count != null && count > 0;
    }

    @Override
    public void deleteAll() {
        jdbcTemplate.update(SQL.DELETE_ALL);
    }

    private static UserCredential createUserCredentialObject(ResultSet rs, int rowNum) throws SQLException {
        UserCredential userCredential = new UserCredential();
        userCredential.setId(rs.getLong("id"));
        userCredential.setUserId(rs.getLong("user_id"));
        userCredential.setLogin(rs.getString("login"));
        userCredential.setPasswordHash(rs.getString("password_hash"));
        userCredential.setActive(rs.getBoolean("is_active"));
        userCredential.setCreatedAt(rs.getTimestamp("created_at").toLocalDateTime());
        userCredential.setUpdatedAt(rs.getTimestamp("updated_at").toLocalDateTime());
        return userCredential;
    }

    private static final class SQL {
        static final String INSERT = "INSERT INTO user_credentials (user_id, login, password_hash) VALUES (?, ?, ?)";
        static final String SELECT_BY_LOGIN = "SELECT * FROM user_credentials WHERE login = ?";
        static final String SELECT_BY_USER_ID = "SELECT * FROM user_credentials WHERE user_id = ?";
        static final String UPDATE_PASSWORD_HASH = "UPDATE user_credentials SET password_hash = ? WHERE user_id = ?";
        static final String UPDATE_IS_ACTIVE = "UPDATE user_credentials SET is_active = ? WHERE user_id = ?";
        static final String EXISTS_BY_LOGIN = "SELECT COUNT(*) FROM user_credentials WHERE login = ?";
        static final String EXISTS_BY_USER_ID = "SELECT COUNT(*) FROM user_credentials WHERE user_id = ?";
        static final String DELETE_ALL = "DELETE FROM user_credentials";
    }
}