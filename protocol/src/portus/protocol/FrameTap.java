package portus.protocol;

/**
 * A read-only view of the frames one {@link Client} sends and receives, for a developer's
 * inspector. Under TLS the wire shows only ciphertext, so this is the one place the protocol
 * can be watched: inside the client, before a frame is encrypted and after one is decrypted.
 *
 * <p>What a tap is given, and what it is not:
 * <ul>
 * <li>every frame, in the order the connection carried it, a sent frame only once it has been
 *     written and a received one only once it has arrived whole;</li>
 * <li>a copy of each payload, so nothing a tap does to it reaches the connection;</li>
 * <li>no file content: for {@code DATA} the payload is {@code null} and only its length is
 *     reported. A file being transferred is not the inspector's to keep.</li>
 * </ul>
 * A tap that throws is ignored: watching a connection must not be able to break it. It is
 * called on the thread that uses the client, so a slow tap slows the transfer.
 */
public interface FrameTap {
    enum Direction {SENT, RECEIVED}

    /** @param payload a copy of the frame's payload, or null for {@code DATA} */
    void frame(Direction direction, FrameType type, int length, byte[] payload);

    FrameTap NONE = (direction, type, length, payload) -> {
    };
}
