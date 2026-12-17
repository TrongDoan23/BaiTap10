package vn.iotstar.exception;

/** Email đã được đăng ký. -> HTTP 409 */
public class EmailAlreadyExistsException extends RuntimeException {

    private static final long serialVersionUID = 1L;

    public EmailAlreadyExistsException(String message) {
        super(message);
    }
}
