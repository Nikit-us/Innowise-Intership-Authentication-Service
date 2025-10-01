package com.innowise.service.impl;

import com.innowise.model.UserCredentialDetail;
import com.innowise.repository.UserCredentialRepository;
import com.innowise.service.UserCredentialService;
import lombok.RequiredArgsConstructor;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.stereotype.Service;

@Service
@RequiredArgsConstructor
public class UserCredentialServiceImpl implements UserCredentialService, UserDetailsService {
    private final UserCredentialRepository userCredentialRepository;

    @Override
    public UserDetails loadUserByUsername(String username) throws UsernameNotFoundException {
        return new UserCredentialDetail(
                userCredentialRepository.findByLogin(username)
                        .orElseThrow(() -> new UsernameNotFoundException("User with login: " + username + " not found"))
        );
    }
}
