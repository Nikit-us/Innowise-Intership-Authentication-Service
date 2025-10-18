package com.innowise.repository;

import com.innowise.model.UserCredential;

import java.util.Optional;

public interface UserCredentialRepository {
    int save(UserCredential userCredential);

    Optional<UserCredential> findByLogin(String login);
    Optional<UserCredential> findByUserId(Long userId);

    int updatePasswordHash(Long userId, String passwordHash);
    int updateIsActive(Long userId, boolean isActive);

    boolean existsByLogin(String login);
    boolean existsByUserId(Long userId);

    void deleteAll();
}