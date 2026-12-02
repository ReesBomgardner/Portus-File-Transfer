package portus.protocol;

import java.io.IOException;

/**
 * The peer broke the protocol, or a request can't be carried out. {@link #error} is what goes on
 * the wire; the message is the specific reason, which stays in the local log (an ERROR frame
 * carries no text).
 */
public class ProtocolException extends IOException {
    public final ErrorCode error;

    public ProtocolException(ErrorCode error, String reason) {
        super(reason);
        this.error = error;
    }
}
