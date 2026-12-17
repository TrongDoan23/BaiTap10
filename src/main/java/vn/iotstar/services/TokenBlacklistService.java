package vn.iotstar.services;

import java.time.Instant;

import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import vn.iotstar.entity.RevokedToken;
import vn.iotstar.repository.RevokedTokenRepository;

/** Quản lý danh sách đen các access token đã bị thu hồi (bảng revoked_tokens). */
@Service
public class TokenBlacklistService {

    private final RevokedTokenRepository repository;

    public TokenBlacklistService(RevokedTokenRepository repository) {
        this.repository = repository;
    }

    @Transactional
    public void revoke(String jti, Instant expiresAt) {
        if (!repository.existsById(jti)) {
            repository.save(new RevokedToken(jti, expiresAt, Instant.now()));
        }
    }

    @Transactional(readOnly = true)
    public boolean isRevoked(String jti) {
        return repository.existsById(jti);
    }

    @Transactional
    public int purgeExpired() {
        return repository.deleteExpired(Instant.now());
    }
}
