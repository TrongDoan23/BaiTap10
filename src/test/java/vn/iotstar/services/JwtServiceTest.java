package vn.iotstar.services;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

import org.junit.jupiter.api.Test;
import org.springframework.security.core.userdetails.UserDetails;

import com.nimbusds.jwt.JWTClaimsSet;

import vn.iotstar.exception.JwtAuthenticationException;

class JwtServiceTest {

    private static final String SECRET = "unit-test-secret-key-0123456789-abcdefghij";

    private final UserDetails user = org.springframework.security.core.userdetails.User
            .withUsername("a@b.com").password("x").roles("USER").build();

    @Test
    void generatedTokenCanBeVerified() {
        JwtService service = new JwtService(SECRET, 60_000, "test");
        String token = service.generateAccessToken(user);

        JWTClaimsSet claims = service.parseAndVerify(token);

        assertEquals("a@b.com", claims.getSubject());
        assertEquals("test", claims.getIssuer());
        assertNotNull(claims.getJWTID());
    }

    @Test
    void expiredTokenIsRejected() {
        JwtService service = new JwtService(SECRET, -1_000, "test");
        String token = service.generateAccessToken(user);

        assertThrows(JwtAuthenticationException.class, () -> service.parseAndVerify(token));
    }

    @Test
    void tokenSignedWithAnotherSecretIsRejected() {
        JwtService attacker = new JwtService("another-secret-key-0123456789-abcdefghijk", 60_000, "test");
        JwtService service = new JwtService(SECRET, 60_000, "test");
        String forged = attacker.generateAccessToken(user);

        assertThrows(JwtAuthenticationException.class, () -> service.parseAndVerify(forged));
    }

    @Test
    void garbageIsRejected() {
        JwtService service = new JwtService(SECRET, 60_000, "test");

        assertThrows(JwtAuthenticationException.class, () -> service.parseAndVerify("khong-phai-jwt"));
    }

    @Test
    void shortSecretIsRejected() {
        assertThrows(IllegalStateException.class, () -> new JwtService("too-short", 60_000, "test"));
    }
}
