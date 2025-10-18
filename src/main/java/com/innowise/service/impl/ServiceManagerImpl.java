package com.innowise.service.impl;

import lombok.Getter;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.boot.context.event.ApplicationReadyEvent;
import org.springframework.context.event.EventListener;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;

@Service
@RequiredArgsConstructor
@Slf4j
public class ServiceManagerImpl {
    private final JwtService jwtService;

    @Getter
    private volatile String serviceToken;

    @EventListener(ApplicationReadyEvent.class)
    public void generateServiceTokenOnStartup() {
        refreshToken();
    }

    @Scheduled(fixedRate = 600000)
    public void checkAndRefreshToken() {
        if (jwtService.isValidServiceToken(serviceToken)) {
            refreshToken();
        }
    }

    private void refreshToken() {
        serviceToken = jwtService.generateServiceToken();
    }
}
