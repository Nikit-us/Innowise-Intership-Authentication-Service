package com.innowise.feing;

import com.innowise.dto.request.UserCreateDto;
import com.innowise.dto.response.UserResponseDto;
import org.springframework.cloud.openfeign.FeignClient;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;

@FeignClient(name = "user-service", url = "${user.service.url}")
public interface UserServiceClient {
    @PostMapping
    UserResponseDto createUser(@RequestBody UserCreateDto userCreateDto);

    @DeleteMapping("/internal/{id}")
    void deleteUser(@PathVariable Long id);
}
