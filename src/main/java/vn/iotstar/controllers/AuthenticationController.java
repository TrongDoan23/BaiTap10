package vn.iotstar.controllers;

import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import jakarta.validation.Valid;
import vn.iotstar.entity.User;
import vn.iotstar.models.LoginResponse;
import vn.iotstar.models.LoginUserModel;
import vn.iotstar.models.MessageResponse;
import vn.iotstar.models.RefreshTokenRequest;
import vn.iotstar.models.RegisterUserModel;
import vn.iotstar.models.UserResponse;
import vn.iotstar.services.AuthenticationService;

@RestController
@RequestMapping("/auth")
public class AuthenticationController {

    private final AuthenticationService authenticationService;

    public AuthenticationController(AuthenticationService authenticationService) {
        this.authenticationService = authenticationService;
    }

    @PostMapping("/signup")
    public ResponseEntity<UserResponse> register(@Valid @RequestBody RegisterUserModel registerUser) {
        User user = authenticationService.signup(registerUser);
        return ResponseEntity.status(HttpStatus.CREATED).body(UserResponse.from(user));
    }

    @PostMapping("/login")
    public ResponseEntity<LoginResponse> login(@Valid @RequestBody LoginUserModel loginUser) {
        return ResponseEntity.ok(authenticationService.login(loginUser));
    }

    /** Đổi refresh token lấy cặp access/refresh token mới (rotation). Không cần access token còn hạn. */
    @PostMapping("/refresh")
    public ResponseEntity<LoginResponse> refresh(@Valid @RequestBody RefreshTokenRequest request) {
        return ResponseEntity.ok(authenticationService.refresh(request.refreshToken()));
    }

    /** Đăng xuất thiết bị hiện tại: thu hồi access token đang dùng (+ refresh token nếu gửi kèm trong body). */
    @PostMapping("/logout")
    public ResponseEntity<MessageResponse> logout(
            @AuthenticationPrincipal User user,
            @RequestHeader(HttpHeaders.AUTHORIZATION) String authorization,
            @RequestBody(required = false) RefreshTokenRequest request) {
        authenticationService.logout(user, bearer(authorization), request == null ? null : request.refreshToken());
        return ResponseEntity.ok(new MessageResponse("Đã đăng xuất"));
    }

    /** Thu hồi 1 refresh token cụ thể của chính mình. */
    @PostMapping("/revoke")
    public ResponseEntity<MessageResponse> revoke(@AuthenticationPrincipal User user,
                                                  @Valid @RequestBody RefreshTokenRequest request) {
        authenticationService.revokeRefreshToken(user, request.refreshToken());
        return ResponseEntity.ok(new MessageResponse("Đã thu hồi refresh token"));
    }

    /** Đăng xuất khỏi mọi thiết bị: thu hồi toàn bộ refresh token + access token hiện tại. */
    @PostMapping("/revoke-all")
    public ResponseEntity<MessageResponse> revokeAll(@AuthenticationPrincipal User user,
                                                     @RequestHeader(HttpHeaders.AUTHORIZATION) String authorization) {
        authenticationService.logoutAll(user, bearer(authorization));
        return ResponseEntity.ok(new MessageResponse("Đã thu hồi toàn bộ phiên đăng nhập"));
    }

    private static String bearer(String authorization) {
        return authorization.substring(7).trim();
    }
}
