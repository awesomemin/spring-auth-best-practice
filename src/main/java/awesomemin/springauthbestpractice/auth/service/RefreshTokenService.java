package awesomemin.springauthbestpractice.auth.service;

import awesomemin.springauthbestpractice.auth.entity.RefreshToken;
import awesomemin.springauthbestpractice.auth.repository.RefreshTokenRepository;
import awesomemin.springauthbestpractice.common.exception.UnauthorizedException;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.time.Instant;
import java.time.temporal.ChronoUnit;

@Service
@RequiredArgsConstructor
public class RefreshTokenService {

    private static final long REFRESH_DAYS = 365;
    private final RefreshTokenRepository refreshTokenRepository;
    private final SecureRandom secureRandom = new SecureRandom();

    @Transactional
    public String issueRefreshToken(Long userId, String deviceId) {
        String raw = generateTokenValue();
        String hash = sha256Hex(raw);

        Instant now = Instant.now();
        Instant expiresAt = now.plus(REFRESH_DAYS, ChronoUnit.DAYS);

        refreshTokenRepository.save(new RefreshToken(userId, hash, expiresAt));
        return raw;
    }

    @Transactional
    public RotateResult rotate(String presentedRefreshToken) {
        if (presentedRefreshToken == null || presentedRefreshToken.isBlank()) {
            throw new UnauthorizedException("invalid refresh token");
        }

        Instant now = Instant.now();

        String presentedHash = sha256Hex(presentedRefreshToken);
        RefreshToken existing = refreshTokenRepository.findByTokenHash(presentedHash)
                .orElseThrow(() -> new UnauthorizedException("invalid refresh token"));

        if (existing.isRevoked() || existing.isExpired(now)) {
            throw new UnauthorizedException("refresh token expired/revoked");
        }

        String newRaw = generateTokenValue();
        String newHash = sha256Hex(newRaw);
        Instant newExpiresAt = now.plus(REFRESH_DAYS, ChronoUnit.DAYS);

        // 기존 토큰 revoke 처리(회전)
        existing.revoke(now);

        // 새 토큰 저장
        refreshTokenRepository.save(new RefreshToken(existing.getUserId(), newHash, newExpiresAt));

        return new RotateResult(existing.getUserId(), newRaw);
    }

    private String generateTokenValue() {
        // 256-bit 정도 랜덤
        byte[] bytes = new byte[32];
        secureRandom.nextBytes(bytes);
        return base64Url(bytes);
    }

    private String base64Url(byte[] bytes) {
        return java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    private String sha256Hex(String raw) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] digest = md.digest(raw.getBytes(StandardCharsets.UTF_8));
            StringBuilder sb = new StringBuilder();
            for (byte b : digest) sb.append(String.format("%02x", b));
            return sb.toString();
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    public record RotateResult(Long userId, String newRefreshToken) {
    }
}