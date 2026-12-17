package vn.iotstar.services;

import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import com.nimbusds.jwt.JWTClaimsSet;

import vn.iotstar.entity.User;
import vn.iotstar.exception.EmailAlreadyExistsException;
import vn.iotstar.exception.RefreshTokenException;
import vn.iotstar.models.LoginResponse;
import vn.iotstar.models.LoginUserModel;
import vn.iotstar.models.RegisterUserModel;
import vn.iotstar.repository.UserRepository;

@Service
public class AuthenticationService {

    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder;
    private final AuthenticationManager authenticationManager;
    private final JwtService jwtService;
    private final RefreshTokenService refreshTokenService;
    private final TokenBlacklistService tokenBlacklistService;

    public AuthenticationService(UserRepository userRepository,
                                 PasswordEncoder passwordEncoder,
                                 AuthenticationManager authenticationManager,
                                 JwtService jwtService,
                                 RefreshTokenService refreshTokenService,
                                 TokenBlacklistService tokenBlacklistService) {
        this.userRepository = userRepository;
        this.passwordEncoder = passwordEncoder;
        this.authenticationManager = authenticationManager;
        this.jwtService = jwtService;
        this.refreshTokenService = refreshTokenService;
        this.tokenBlacklistService = tokenBlacklistService;
    }

    @Transactional
    public User signup(RegisterUserModel input) {
        String email = normalize(input.email());
        if (userRepository.existsByEmail(email)) {
            throw new EmailAlreadyExistsException("Email đã được đăng ký");
        }
        User user = new User();
        user.setFullName(input.fullName().trim());
        user.setEmail(email);
        user.setPassword(passwordEncoder.encode(input.password()));
        return userRepository.save(user);
    }

    /** Đăng nhập: xác thực email/mật khẩu -> cấp access token + refresh token. */
    public LoginResponse login(LoginUserModel input) {
        String email = normalize(input.email());
        authenticationManager.authenticate(new UsernamePasswordAuthenticationToken(email, input.password()));

        User user = userRepository.findByEmail(email).orElseThrow();
        String refreshToken = refreshTokenService.createRefreshToken(user);
        return buildResponse(user, refreshToken);
    }

    /** Dùng refresh token để lấy cặp token mới (refresh token cũ bị thu hồi). */
    public LoginResponse refresh(String rawRefreshToken) {
        RefreshTokenService.RotationResult result = refreshTokenService.rotate(rawRefreshToken);
        return buildResponse(result.user(), result.refreshToken());
    }

    /** Đăng xuất thiết bị hiện tại: thu hồi access token đang dùng (+ refresh token nếu có gửi kèm). */
    public void logout(User user, String accessToken, String refreshToken) {
        blacklistAccessToken(accessToken);
        if (refreshToken != null && !refreshToken.isBlank()) {
            refreshTokenService.revoke(refreshToken, user);
        }
    }

    /** Thu hồi 1 refresh token cụ thể của chính user. */
    public void revokeRefreshToken(User user, String refreshToken) {
        if (!refreshTokenService.revoke(refreshToken, user)) {
            throw new RefreshTokenException("Refresh token không tồn tại hoặc không thuộc về bạn");
        }
    }

    /** Đăng xuất khỏi mọi thiết bị: thu hồi toàn bộ refresh token + access token hiện tại. */
    public void logoutAll(User user, String accessToken) {
        refreshTokenService.revokeAll(user);
        blacklistAccessToken(accessToken);
    }

    // ---------------------------------------------------------------

    private LoginResponse buildResponse(User user, String refreshToken) {
        String accessToken = jwtService.generateAccessToken(user);
        return new LoginResponse(accessToken, refreshToken, "Bearer", jwtService.getAccessTokenExpirationSeconds());
    }

    private void blacklistAccessToken(String accessToken) {
        JWTClaimsSet claims = jwtService.parseAndVerify(accessToken);
        tokenBlacklistService.revoke(claims.getJWTID(), claims.getExpirationTime().toInstant());
    }

    private static String normalize(String email) {
        return email.trim().toLowerCase();
    }
}
