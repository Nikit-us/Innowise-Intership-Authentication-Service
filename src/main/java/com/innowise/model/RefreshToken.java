package com.innowise.model;

import lombok.Getter;
import lombok.Setter;

import java.time.LocalDateTime;

@Getter
@Setter
public class RefreshToken {
    private Long id;
    private Long userId;
    private String tokenHash;
    private LocalDateTime expiresTime;
    private boolean isRevoked;
    private LocalDateTime createdAt;
}
