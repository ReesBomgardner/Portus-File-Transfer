package portus.protocol;

import java.io.IOException;

/** The first bytes of a connection weren't a HELLO: the server closes without answering. */
public class NotPortusException extends IOException {
    public NotPortusException(String reason) {
        super(reason);
    }
}
