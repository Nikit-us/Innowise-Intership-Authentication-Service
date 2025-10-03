package com.innowise.service;


import com.innowise.dto.request.LoginRequestDto;
import com.innowise.dto.request.UserRegistrationDto;
import com.innowise.model.UserCredential;

public interface UserCredentialService {
    void saveUserCredential(UserRegistrationDto dto);
    UserCredential findUserCredential(LoginRequestDto loginRequestDto);
    UserCredential findUserCredentialByLogin(String login);
}
