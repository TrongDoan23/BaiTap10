package vn.iotstar.services;

import java.nio.charset.StandardCharsets;
import java.text.ParseException;
import java.util.Date;
import java.util.List;
import java.util.UUID;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.stereotype.Service;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.MACSigner;
import com.nimbusds.jose.crypto.MACVerifier;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;

import vn.iotstar.exception.JwtAuthenticationException;

/**
 * Tạo / xác thực access token (JWT) bằng thư viện Nimbus JOSE + JWT, thuật toán HS256.
 * (Slide gốc dùng jjwt: Jwts.builder()/Jwts.parser(); ở đây thay bằng SignedJWT + MACSigner/MACVerifier.)
 */
@Service
public class JwtService {

    private final byte[] secret;
    private final long accessTokenExpirationMs;
    private final String issuer;

    public JwtService(@Value("${security.jwt.secret}") String secret,
                      @Value("${security.jwt.access-token-expiration-ms}") long accessTokenExpirationMs,
                      @Value("${security.jwt.issuer}") String issuer) {
        this.secret = secret.getBytes(StandardCharsets.UTF_8);
        if (this.secret.length < 32) {
            throw new IllegalStateException(
                    "security.jwt.secret phải dài tối thiểu 32 ký tự (256 bit) để dùng thuật toán HS256");
        }
        this.accessTokenExpirationMs = accessTokenExpirationMs;
        this.issuer = issuer;
    }

    /** Tạo access token: header {alg: HS256, typ: JWT}, payload {iss, sub, jti, iat, exp, roles}. */
    public String generateAccessToken(UserDetails userDetails) {
        Date now = new Date();
        Date expiration = new Date(now.getTime() + accessTokenExpirationMs);

        List<String> roles = userDetails.getAuthorities().stream()
                .map(GrantedAuthority::getAuthority)
                .toList();

        JWTClaimsSet claims = new JWTClaimsSet.Builder()
                .issuer(issuer)
                .subject(userDetails.getUsername())
                .jwtID(UUID.randomUUID().toString())   // dùng để thu hồi (revoke) token
                .issueTime(now)
                .expirationTime(expiration)
                .claim("roles", roles)
                .build();

        SignedJWT jwt = new SignedJWT(
                new JWSHeader.Builder(JWSAlgorithm.HS256).type(JOSEObjectType.JWT).build(),
                claims);
        try {
            jwt.sign(new MACSigner(secret));
        } catch (JOSEException e) {
            throw new IllegalStateException("Không thể ký JWT", e);
        }
        return jwt.serialize();
    }

    /**
     * Parse + kiểm tra: thuật toán, chữ ký, issuer, thời hạn.
     *
     * @throws JwtAuthenticationException nếu token không hợp lệ
     */
    public JWTClaimsSet parseAndVerify(String token) {
        try {
            SignedJWT jwt = SignedJWT.parse(token);

            // Chặn alg khác HS256 (đặc biệt là "none")
            if (!JWSAlgorithm.HS256.equals(jwt.getHeader().getAlgorithm())) {
                throw new JwtAuthenticationException("Thuật toán ký của token không được hỗ trợ");
            }
            if (!jwt.verify(new MACVerifier(secret))) {
                throw new JwtAuthenticationException("Chữ ký của token không hợp lệ");
            }

            JWTClaimsSet claims = jwt.getJWTClaimsSet();
            if (!issuer.equals(claims.getIssuer())) {
                throw new JwtAuthenticationException("Issuer của token không hợp lệ");
            }
            if (claims.getSubject() == null || claims.getJWTID() == null) {
                throw new JwtAuthenticationException("Token thiếu thông tin bắt buộc");
            }
            Date exp = claims.getExpirationTime();
            if (exp == null) {
                throw new JwtAuthenticationException("Token không có thời hạn");
            }
            if (exp.before(new Date())) {
                throw new JwtAuthenticationException("Access token đã hết hạn");
            }
            return claims;
        } catch (ParseException | JOSEException e) {
            throw new JwtAuthenticationException("Access token sai định dạng hoặc không hợp lệ", e);
        }
    }

    /** Thời gian sống của access token, tính bằng giây. */
    public long getAccessTokenExpirationSeconds() {
        return accessTokenExpirationMs / 1000;
    }
}
