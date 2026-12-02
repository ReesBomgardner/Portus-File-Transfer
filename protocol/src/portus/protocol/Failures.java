package portus.protocol;

import java.io.EOFException;
import java.net.UnknownHostException;
import java.nio.channels.AsynchronousCloseException;
import java.nio.channels.ClosedChannelException;
import java.nio.channels.UnresolvedAddressException;

/**
 * Turns an exception into the text shown to a person. Many I/O exceptions carry no message
 * (an unresolvable address, a closed channel), and printing {@code getMessage()} directly then
 * shows the word "null"; this never does.
 */
public final class Failures {

    private Failures() {
    }

    public static String describe(Throwable failure) {
        if (failure == null) return "unknown error";
        if (failure instanceof UnknownHostException || failure instanceof UnresolvedAddressException) {
            return "the host name could not be resolved";
        }
        for (Throwable each = failure; each != null; each = each.getCause() == each ? null : each.getCause()) {
            // "Connection refused: getsockopt" says nothing to most people. A refusal comes from
            // the machine itself (a firewall drops instead, and the attempt times out).
            if (each instanceof java.net.ConnectException && String.valueOf(each.getMessage()).toLowerCase(java.util.Locale.ROOT).contains("refused")) {
                return "nothing is listening there: the server isn't running, its sharing is off, or the port is wrong";
            }
        }
        String message = failure.getMessage();
        if (message != null && !message.isBlank()) return message;
        if (failure instanceof AsynchronousCloseException) return "the connection was closed while waiting";
        if (failure instanceof ClosedChannelException) return "the connection was closed";
        if (failure instanceof EOFException) return "the connection ended before the message was complete";
        if (failure.getCause() != null && failure.getCause() != failure) return describe(failure.getCause());
        return failure.getClass().getSimpleName();
    }
}
