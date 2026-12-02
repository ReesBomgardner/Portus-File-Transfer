package portus.protocol;

import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;

/**
 * Frame headers: one type byte and a four-byte big-endian payload length (section 4).
 * Works on plain streams, so it doesn't matter what carries them (a socket, TLS, a byte array).
 */
public final class Frames {
    public static final int HEADER_BYTES = 5;
    /** The largest payload a frame may carry. Fixed by the protocol; never negotiated. */
    public static final int MAX_PAYLOAD = 65_536;

    private Frames() {
    }

    public record Header(FrameType type, int length) {
    }

    /**
     * Checks a header in the order the specification requires: the length first, then the type.
     * Both are known before a single payload byte is read or any buffer is allocated.
     */
    public static Header parseHeader(byte[] header) throws ProtocolException {
        if (header.length != HEADER_BYTES) throw new IllegalArgumentException("a header is 5 bytes");
        long length = ((header[1] & 0xFFL) << 24) | ((header[2] & 0xFFL) << 16) | ((header[3] & 0xFFL) << 8) | (header[4] & 0xFFL);
        if (length > MAX_PAYLOAD) {
            throw new ProtocolException(ErrorCode.FRAME_TOO_LARGE, "frame length " + length + " exceeds " + MAX_PAYLOAD);
        }
        FrameType type = FrameType.lookup(header[0] & 0xFF);
        if (type == null) {
            throw new ProtocolException(ErrorCode.UNEXPECTED_FRAME, String.format("unknown frame type 0x%02X", header[0] & 0xFF));
        }
        return new Header(type, (int) length);
    }

    public static byte[] encode(FrameType type, byte[] payload) {
        if (payload.length > MAX_PAYLOAD) throw new IllegalArgumentException("payload of " + payload.length + " bytes");
        byte[] frame = new byte[HEADER_BYTES + payload.length];
        frame[0] = (byte) type.code;
        frame[1] = (byte) (payload.length >>> 24);
        frame[2] = (byte) (payload.length >>> 16);
        frame[3] = (byte) (payload.length >>> 8);
        frame[4] = (byte) payload.length;
        System.arraycopy(payload, 0, frame, HEADER_BYTES, payload.length);
        return frame;
    }

    /** Writes one frame with a single call, so it reaches the stream whole. */
    public static void write(OutputStream out, FrameType type, byte[] payload) throws IOException {
        out.write(encode(type, payload));
        out.flush();
    }

    /**
     * Reads the next header, or returns null if the stream ended cleanly before its first byte.
     * An end anywhere later is an {@link EOFException}.
     */
    public static Header readHeader(InputStream in) throws IOException {
        byte[] header = new byte[HEADER_BYTES];
        int first = in.read(header, 0, 1);
        if (first < 0) return null;
        readFully(in, header, first, HEADER_BYTES - first);
        return parseHeader(header);
    }

    public static byte[] readPayload(InputStream in, Header header) throws IOException {
        byte[] payload = new byte[header.length()];
        readFully(in, payload, 0, payload.length);
        return payload;
    }

    public static void readFully(InputStream in, byte[] into, int offset, int length) throws IOException {
        int done = 0;
        while (done < length) {
            int n = in.read(into, offset + done, length - done);
            if (n < 0) throw new EOFException("the connection ended in the middle of a frame");
            done += n;
        }
    }
}
