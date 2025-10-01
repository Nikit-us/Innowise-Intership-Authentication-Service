package com.innowise.filter;

import com.innowise.model.UserCredential;
import com.innowise.model.UserCredentialDetail;
import com.innowise.service.UserCredentialService;
import com.innowise.service.impl.JwtService;
import jakarta.servlet.FilterChain;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.security.core.context.SecurityContextHolder;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.*;

@ExtendWith(MockitoExtension.class)
class JwtFilterTest {
    @Mock
    private JwtService jwtService;

    @Mock
    private UserCredentialService userCredentialService;

    @Mock
    private HttpServletRequest request;

    @Mock
    private HttpServletResponse response;

    @Mock
    private FilterChain filterChain;

    @InjectMocks
    private JwtFilter jwtFilter;

    @BeforeEach
    void setUp() {
        SecurityContextHolder.clearContext();
    }

    @Test
    void doFilterInternal_whenValidToken_shouldSetAuthentication() throws Exception {
        String token = "valid-token";
        String login = "user";
        UserCredentialDetail userDetails = new UserCredentialDetail(new UserCredential());

        when(request.getHeader("Authorization")).thenReturn("Bearer " + token);
        when(jwtService.getTokenType(token)).thenReturn("access_token");
        when(jwtService.extractLogin(token)).thenReturn(login);
        when(userCredentialService.loadUserByUsername(login)).thenReturn(userDetails);
        when(jwtService.isValidAccessToken(token, userDetails)).thenReturn(true);

        jwtFilter.doFilterInternal(request, response, filterChain);

        assertThat(SecurityContextHolder.getContext().getAuthentication()).isNotNull();
        assertThat(SecurityContextHolder.getContext().getAuthentication().getName()).isEqualTo(userDetails.getUsername());
        verify(filterChain, times(1)).doFilter(request, response);
    }

    @Test
    void doFilterInternal_whenNoAuthorizationHeader_shouldNotSetAuthentication() throws Exception {
        when(request.getHeader("Authorization")).thenReturn(null);

        jwtFilter.doFilterInternal(request, response, filterChain);

        assertThat(SecurityContextHolder.getContext().getAuthentication()).isNull();
        verify(filterChain, times(1)).doFilter(request, response);
    }

    @Test
    void doFilterInternal_whenHeaderDoesNotStartWithBearer_shouldNotSetAuthentication() throws Exception {
        when(request.getHeader("Authorization")).thenReturn("Basic some_credentials");

        jwtFilter.doFilterInternal(request, response, filterChain);

        assertThat(SecurityContextHolder.getContext().getAuthentication()).isNull();
        verify(filterChain, times(1)).doFilter(request, response);
    }

    @Test
    void doFilterInternal_whenTokenIsRefresh_shouldNotSetAuthentication() throws Exception {
        String refreshToken = "refresh-token";
        when(request.getHeader("Authorization")).thenReturn("Bearer " + refreshToken);
        when(jwtService.getTokenType(refreshToken)).thenReturn("refresh_token");

        jwtFilter.doFilterInternal(request, response, filterChain);

        assertThat(SecurityContextHolder.getContext().getAuthentication()).isNull();
        verify(filterChain, times(1)).doFilter(request, response);
    }
}