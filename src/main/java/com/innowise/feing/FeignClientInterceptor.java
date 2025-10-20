package com.innowise.feing;

import com.innowise.service.impl.ServiceManagerImpl;
import feign.RequestInterceptor;
import feign.RequestTemplate;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;

@Component
@RequiredArgsConstructor
@Slf4j
public class FeignClientInterceptor implements RequestInterceptor {
    private final ServiceManagerImpl serviceManager;

    @Override
    public void apply(RequestTemplate template) {
        String token = serviceManager.getServiceToken();
        template.header("Authorization", "Bearer " + token);
    }
}