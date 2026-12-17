package vn.iotstar.models;

import jakarta.validation.constraints.NotBlank;

public record LoginUserModel(
        @NotBlank(message = "Email không được để trống") String email,
        @NotBlank(message = "Mật khẩu không được để trống") String password) {
}
