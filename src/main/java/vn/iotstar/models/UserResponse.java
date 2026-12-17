package vn.iotstar.models;

import java.time.Instant;

import vn.iotstar.entity.User;

/** DTO trả về cho client - KHÔNG chứa password. */
public record UserResponse(Long id, String fullName, String email, String images, String role,
                           Instant createdAt, Instant updatedAt) {

    public static UserResponse from(User u) {
        return new UserResponse(u.getId(), u.getFullName(), u.getEmail(), u.getImages(), u.getRole(),
                u.getCreatedAt(), u.getUpdatedAt());
    }
}
