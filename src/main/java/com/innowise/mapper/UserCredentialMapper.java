package com.innowise.mapper;

import com.innowise.dto.request.UserRegistrationDto;
import com.innowise.model.UserCredential;
import org.mapstruct.Context;
import org.mapstruct.Mapper;
import org.mapstruct.Mapping;
import org.mapstruct.MappingConstants;
import org.springframework.security.crypto.password.PasswordEncoder;

@Mapper(componentModel = MappingConstants.ComponentModel.SPRING)
public interface UserCredentialMapper {
    @Mapping(target = "id", ignore = true)
    @Mapping(target = "passwordHash", expression = "java(passwordEncoder.encode(dto.password()))")
    UserCredential toEntity(UserRegistrationDto dto, @Context PasswordEncoder passwordEncoder);
}
