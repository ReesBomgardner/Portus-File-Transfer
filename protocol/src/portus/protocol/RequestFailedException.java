package portus.protocol;

import java.io.IOException;

/** The server answered a request with an ERROR frame. */
public class RequestFailedException extends IOException {
    /** The code as sent; {@link #error} is null if this client doesn't know it. */
    public final int code;
    public final ErrorCode error;
    /** True if the server closed the connection with this error. */
    public final boolean fatal;

    public RequestFailedException(int code, boolean fatal) {
        super(describe(code) + (fatal ? " (connection closed by the server)" : ""));
        this.code = code;
        this.error = ErrorCode.lookup(code);
        this.fatal = fatal;
    }

    private static String describe(int code) {
        ErrorCode known = ErrorCode.lookup(code);
        return known != null ? known.name() : String.format("unknown error code 0x%04X", code);
    }
}
