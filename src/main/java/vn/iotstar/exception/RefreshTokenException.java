package vn.iotstar.exception;

/** Refresh token không hợp lệ / hết hạn / đã bị thu hồi. -> HTTP 401 */
public class RefreshTokenException extends RuntimeException {

    private static final long serialVersionUID = 1L;

    public RefreshTokenException(String message) {
        super(message);
    }
}
