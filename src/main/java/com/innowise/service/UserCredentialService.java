package com.innowise.service;


import com.innowise.dto.request.LoginRequestDto;
import com.innowise.dto.request.UserCredentialDto;
import com.innowise.model.UserCredential;

public interface UserCredentialService {
    void saveUserCredential(UserCredentialDto dto);
    UserCredential findUserCredential(LoginRequestDto loginRequestDto);
    UserCredential findUserCredentialByLogin(String login);
}
