package vn.iotstar.exception;

import org.springframework.security.core.AuthenticationException;

/** Access token sai định dạng / sai chữ ký / hết hạn / đã bị thu hồi. -> HTTP 401 */
public class JwtAuthenticationException extends AuthenticationException {

    private static final long serialVersionUID = 1L;

    public JwtAuthenticationException(String message) {
        super(message);
    }

    public JwtAuthenticationException(String message, Throwable cause) {
        super(message, cause);
    }
}
