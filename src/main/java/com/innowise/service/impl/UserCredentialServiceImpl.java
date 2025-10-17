package com.innowise.service.impl;

import com.innowise.dto.request.LoginRequestDto;
import com.innowise.dto.request.UserCreateDto;
import com.innowise.dto.request.UserCredentialDto;
import com.innowise.exception.InvalidCredentialsException;
import com.innowise.exception.UserAlreadyExistsException;
import com.innowise.exception.UserNotFoundException;
import com.innowise.model.UserCredential;
import com.innowise.repository.UserCredentialRepository;
import com.innowise.service.UserCredentialService;
import lombok.RequiredArgsConstructor;
import org.mindrot.jbcrypt.BCrypt;
import org.springframework.stereotype.Service;

@Service
@RequiredArgsConstructor
public class UserCredentialServiceImpl implements UserCredentialService {
    private final UserCredentialRepository userCredentialRepository;

    @Override
    public void saveUserCredential(UserCredentialDto dto) {
        if (userCredentialRepository.findByLogin(dto.login()).isPresent()) {
            throw new UserAlreadyExistsException("User with login '" + dto.login() + "' already exists");
        }

        UserCredential user = new UserCredential();
        user.setUserId(dto.userId());
        user.setLogin(dto.login());
        user.setPasswordHash(hash(dto.password()));

        userCredentialRepository.save(user);
    }

    @Override
    public UserCredential findUserCredential(LoginRequestDto loginRequestDto) {
        String login = loginRequestDto.login();

        UserCredential user = userCredentialRepository.findByLogin(login)
                .orElseThrow(() -> new InvalidCredentialsException("Invalid login or password"));

        if (!isValidHash(loginRequestDto.password(), user.getPasswordHash())) {
            throw new InvalidCredentialsException("Invalid login or password");
        }
        return user;
    }

    @Override
    public UserCredential findUserCredentialByLogin(String login) {
        return userCredentialRepository.findByLogin(login)
                .orElseThrow(() -> new UserNotFoundException("User not found"));
    }


    private String hash(String plainText) {
        return BCrypt.hashpw(plainText, BCrypt.gensalt());
    }

    private boolean isValidHash(String plaiText, String hash) {
        return BCrypt.checkpw(plaiText, hash);
    }
}
