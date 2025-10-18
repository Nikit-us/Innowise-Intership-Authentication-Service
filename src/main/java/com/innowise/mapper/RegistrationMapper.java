package com.innowise.mapper;

import com.innowise.dto.request.RegistrationDto;
import com.innowise.dto.request.UserCreateDto;
import com.innowise.dto.request.UserCredentialDto;
import org.mapstruct.Mapper;
import org.mapstruct.MappingConstants;

@Mapper(componentModel = MappingConstants.ComponentModel.SPRING)
public interface RegistrationMapper {
    UserCredentialDto toUserCredentialDto(Long userId, RegistrationDto registrationDto);
    UserCreateDto toUserCreateDto(RegistrationDto registrationDto);
}
