package vn.iotstar.services;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.Base64;
import java.util.HexFormat;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import vn.iotstar.entity.RefreshToken;
import vn.iotstar.entity.User;
import vn.iotstar.exception.RefreshTokenException;
import vn.iotstar.repository.RefreshTokenRepository;

/**
 * Quản lý refresh token trong DB:
 *  - tạo (trả token gốc 1 lần duy nhất, DB chỉ lưu SHA-256)
 *  - xoay vòng (rotation): mỗi lần refresh, token cũ bị thu hồi và cấp token mới
 *  - phát hiện dùng lại token cũ (reuse detection) -> thu hồi toàn bộ phiên của user
 *  - thu hồi 1 token / tất cả token của user
 */
@Service
public class RefreshTokenService {

    private static final SecureRandom RANDOM = new SecureRandom();

    private final RefreshTokenRepository repository;
    private final long refreshTokenExpirationMs;

    public record RotationResult(User user, String refreshToken) {
    }

    public RefreshTokenService(RefreshTokenRepository repository,
                               @Value("${security.jwt.refresh-token-expiration-ms}") long refreshTokenExpirationMs) {
        this.repository = repository;
        this.refreshTokenExpirationMs = refreshTokenExpirationMs;
    }

    @Transactional
    public String createRefreshToken(User user) {
        String raw = generateRawToken();
        Instant now = Instant.now();

        RefreshToken entity = new RefreshToken();
        entity.setTokenHash(hash(raw));
        entity.setUser(user);
        entity.setCreatedAt(now);
        entity.setExpiresAt(now.plusMillis(refreshTokenExpirationMs));
        entity.setRevoked(false);
        repository.save(entity);
        return raw;
    }

    /**
     * noRollbackFor: khi phát hiện token bị dùng lại, ta vừa thu hồi toàn bộ token của user
     * rồi mới ném exception -> thay đổi này phải được commit, không được rollback.
     */
    @Transactional(noRollbackFor = RefreshTokenException.class)
    public RotationResult rotate(String rawToken) {
        RefreshToken current = repository.findByTokenHash(hash(rawToken))
                .orElseThrow(() -> new RefreshTokenException("Refresh token không hợp lệ"));

        User user = current.getUser();
        Instant now = Instant.now();

        if (current.isRevoked()) {
            repository.revokeAllByUser(user, now);
            throw new RefreshTokenException(
                    "Refresh token đã bị thu hồi hoặc đã được sử dụng. "
                            + "Toàn bộ phiên đăng nhập của tài khoản đã bị thu hồi, vui lòng đăng nhập lại");
        }
        if (current.getExpiresAt().isBefore(now)) {
            throw new RefreshTokenException("Refresh token đã hết hạn, vui lòng đăng nhập lại");
        }
        if (!user.isEnabled()) {
            throw new RefreshTokenException("Tài khoản đã bị vô hiệu hóa");
        }

        current.setRevoked(true);
        current.setRevokedAt(now);

        String newRaw = createRefreshToken(user);
        return new RotationResult(user, newRaw);
    }

    /** Thu hồi 1 refresh token (chỉ khi nó thuộc về owner). Trả về false nếu không tìm thấy. */
    @Transactional
    public boolean revoke(String rawToken, User owner) {
        return repository.findByTokenHash(hash(rawToken))
                .filter(t -> t.getUser().getId().equals(owner.getId()))
                .map(t -> {
                    if (!t.isRevoked()) {
                        t.setRevoked(true);
                        t.setRevokedAt(Instant.now());
                    }
                    return true;
                })
                .orElse(false);
    }

    @Transactional
    public int revokeAll(User user) {
        return repository.revokeAllByUser(user, Instant.now());
    }

    @Transactional
    public int purgeExpired() {
        return repository.deleteExpired(Instant.now());
    }

    // ---------------------------------------------------------------

    private static String generateRawToken() {
        byte[] bytes = new byte[48];
        RANDOM.nextBytes(bytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    private static String hash(String raw) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            return HexFormat.of().formatHex(md.digest(raw.getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }
}
