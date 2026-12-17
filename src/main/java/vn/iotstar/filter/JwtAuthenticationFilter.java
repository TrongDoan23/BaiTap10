package vn.iotstar.filter;

import java.io.IOException;

import org.springframework.lang.NonNull;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.web.authentication.WebAuthenticationDetailsSource;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import com.nimbusds.jwt.JWTClaimsSet;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import vn.iotstar.configs.JsonSecurityErrorHandler;
import vn.iotstar.exception.JwtAuthenticationException;
import vn.iotstar.services.JwtService;
import vn.iotstar.services.TokenBlacklistService;

/**
 * Đọc header "Authorization: Bearer <token>", xác thực JWT (Nimbus), kiểm tra token chưa bị thu hồi,
 * rồi đặt Authentication vào SecurityContext.
 */
@Component
public class JwtAuthenticationFilter extends OncePerRequestFilter {

    private final JwtService jwtService;
    private final UserDetailsService userDetailsService;
    private final TokenBlacklistService tokenBlacklistService;
    private final JsonSecurityErrorHandler errorHandler;

    public JwtAuthenticationFilter(JwtService jwtService,
                                   UserDetailsService userDetailsService,
                                   TokenBlacklistService tokenBlacklistService,
                                   JsonSecurityErrorHandler errorHandler) {
        this.jwtService = jwtService;
        this.userDetailsService = userDetailsService;
        this.tokenBlacklistService = tokenBlacklistService;
        this.errorHandler = errorHandler;
    }

    /**
     * Các endpoint công khai không cần kiểm tra token. Quan trọng với /auth/refresh:
     * client thường còn đính kèm access token đã hết hạn, không được vì thế mà bị chặn.
     */
    @Override
    protected boolean shouldNotFilter(@NonNull HttpServletRequest request) {
        String path = request.getServletPath();
        return path.equals("/auth/login") || path.equals("/auth/signup") || path.equals("/auth/refresh");
    }

    @Override
    protected void doFilterInternal(@NonNull HttpServletRequest request,
                                    @NonNull HttpServletResponse response,
                                    @NonNull FilterChain filterChain) throws ServletException, IOException {

        final String authHeader = request.getHeader("Authorization");
        if (authHeader == null || !authHeader.startsWith("Bearer ")) {
            filterChain.doFilter(request, response);
            return;
        }

        try {
            final String token = authHeader.substring(7).trim();
            JWTClaimsSet claims = jwtService.parseAndVerify(token);

            if (tokenBlacklistService.isRevoked(claims.getJWTID())) {
                throw new JwtAuthenticationException("Access token đã bị thu hồi, vui lòng đăng nhập lại");
            }

            if (SecurityContextHolder.getContext().getAuthentication() == null) {
                UserDetails userDetails = userDetailsService.loadUserByUsername(claims.getSubject());
                if (!userDetails.isEnabled() || !userDetails.isAccountNonLocked()) {
                    throw new JwtAuthenticationException("Tài khoản đã bị khóa hoặc bị vô hiệu hóa");
                }

                UsernamePasswordAuthenticationToken authToken = new UsernamePasswordAuthenticationToken(
                        userDetails, null, userDetails.getAuthorities());
                authToken.setDetails(new WebAuthenticationDetailsSource().buildDetails(request));
                SecurityContextHolder.getContext().setAuthentication(authToken);
            }
        } catch (AuthenticationException ex) {
            SecurityContextHolder.clearContext();
            errorHandler.commence(request, response, ex);
            return;
        }

        filterChain.doFilter(request, response);
    }
}
