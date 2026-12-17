package vn.iotstar.tasks;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

import vn.iotstar.services.RefreshTokenService;
import vn.iotstar.services.TokenBlacklistService;

/** Dọn các token đã hết hạn khỏi DB mỗi ngày lúc 03:00. */
@Component
public class TokenCleanupTask {

    private static final Logger log = LoggerFactory.getLogger(TokenCleanupTask.class);

    private final RefreshTokenService refreshTokenService;
    private final TokenBlacklistService tokenBlacklistService;

    public TokenCleanupTask(RefreshTokenService refreshTokenService, TokenBlacklistService tokenBlacklistService) {
        this.refreshTokenService = refreshTokenService;
        this.tokenBlacklistService = tokenBlacklistService;
    }

    @Scheduled(cron = "0 0 3 * * *")
    public void purgeExpiredTokens() {
        int refresh = refreshTokenService.purgeExpired();
        int revoked = tokenBlacklistService.purgeExpired();
        log.info("Đã dọn {} refresh token và {} revoked token hết hạn", refresh, revoked);
    }
}
