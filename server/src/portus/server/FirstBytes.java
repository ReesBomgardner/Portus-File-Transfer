package portus.server;

import java.util.HexFormat;

/**
 * What a connection's first bytes look like, for the log when its handshake fails: a browser tab
 * on the server's address that keeps sending HTTP gets its own computer banned, and without this
 * only a packet capture would show what it was. A few bytes as hex can't put anything into the
 * log but hex digits.
 */
final class FirstBytes {
    /** How many are read before the handshake and shown. */
    static final int SHOWN = 8;

    private FirstBytes() {
    }

    /** Null for the start of a TLS 1.0 to 1.3 handshake (nothing to add), else what was sent. */
    static String describe(byte[] bytes, int count) {
        if (count <= 0) return "it sent nothing";
        if (count >= 3 && bytes[0] == 0x16 && bytes[1] == 0x03 && bytes[2] >= 0x01 && bytes[2] <= 0x04) return null;
        return "its first bytes were " + HexFormat.ofDelimiter(" ").formatHex(bytes, 0, Math.min(count, SHOWN)) + " (" + guess(bytes, count) + ")";
    }

    private static String guess(byte[] b, int n) {
        String ascii = new String(b, 0, Math.min(n, SHOWN), java.nio.charset.StandardCharsets.ISO_8859_1);
        for (String method : new String[] {"GET ", "POST", "HEAD", "PUT ", "OPTI", "DELE", "CONN", "PATC", "PRI "}) {
            if (ascii.startsWith(method)) return "looks like HTTP: a browser or a web client";
        }
        if (ascii.startsWith("SSH-")) return "looks like SSH";
        if (b[0] == 0x16) return "a TLS record of a version this server doesn't speak";
        if ((b[0] & 0x80) != 0 && n >= 3 && b[2] == 0x01) return "looks like an SSL 2 hello";
        if (b[0] == 0x10) return "looks like a Portus HELLO sent without TLS";
        return "not TLS";
    }
}
