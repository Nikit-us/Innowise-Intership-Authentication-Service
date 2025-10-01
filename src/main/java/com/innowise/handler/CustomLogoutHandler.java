package com.innowise.handler;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.innowise.dto.request.LogoutRequestDto;
import com.innowise.service.RefreshTokenService;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.HttpHeaders;
import org.springframework.security.core.Authentication;
import org.springframework.security.web.authentication.logout.LogoutHandler;
import org.springframework.stereotype.Component;

import java.io.IOException;
import java.util.Optional;

@Component
@RequiredArgsConstructor
@Slf4j
public class CustomLogoutHandler implements LogoutHandler {
    private final RefreshTokenService refreshTokenService;
    private final ObjectMapper objectMapper = new ObjectMapper();

    @Override
    public void logout(HttpServletRequest request,
                       HttpServletResponse response,
                       Authentication authentication) {

        log.info("request", request.getMethod());
        if(!"POST".equalsIgnoreCase(request.getMethod())) {
            log.warn("Logout request is not a POST request. Path: {}", request.getRequestURI());
            return;
        }

        try {
            LogoutRequestDto logoutRequest = objectMapper.readValue(request.getInputStream(), LogoutRequestDto.class);

            String refreshToken = logoutRequest.refreshToken();

            if (refreshToken != null && !refreshToken.isBlank()) {
                refreshTokenService.revokeToken(refreshToken);
                log.info("Refresh token revoked successfully.");
            } else {
                log.warn("Logout request did not contain a refresh token.");
            }

        } catch (IOException e) {
            log.error("Error reading logout request body", e);
        }
    }
}
