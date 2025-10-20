package com.innowise.config;

import com.innowise.feing.FeignClientInterceptor;
import feign.RequestInterceptor;
import lombok.RequiredArgsConstructor;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

@Configuration
@RequiredArgsConstructor
public class FeignConfig {
    private final FeignClientInterceptor feignClientInterceptor;
    @Bean
    public RequestInterceptor requestInterceptor() {
        return feignClientInterceptor;
    }
}