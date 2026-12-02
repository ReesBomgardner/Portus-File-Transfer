package portus.protocol.tls;

import java.util.Locale;

/**
 * A server's address and key in one line, {@code portus://HOST:PORT#SHA256:…}, which the server
 * prints to be pasted on a device. A device given one trusts that key from its first connection,
 * with nothing to compare by eye, and refuses any other, as for a key already trusted. It is as
 * trustworthy as the way it was passed on: copy it over a channel you trust.
 */
public record Pairing(String host, int port, String fingerprint) {
    private static final String PREFIX = "portus://";
    private static final String FINGERPRINT = "SHA256:[A-Za-z0-9+/]{43}";

    public Pairing {
        if (host == null || host.isBlank() || host.contains("#") || host.contains("/")) {
            throw new IllegalArgumentException("a pairing code needs a host name or address");
        }
        if (port < 1 || port > 65535) throw new IllegalArgumentException("a pairing code's port must be between 1 and 65535");
        if (fingerprint == null || !fingerprint.matches(FINGERPRINT)) {
            throw new IllegalArgumentException("a pairing code ends with the server's key, #SHA256: and 43 more characters");
        }
    }

    /** True if {@code text} is meant as a pairing code, whether or not it is a valid one. */
    public static boolean looksLike(String text) {
        return text != null && text.strip().toLowerCase(Locale.ROOT).startsWith(PREFIX);
    }

    public static Pairing parse(String text) {
        if (!looksLike(text)) throw new IllegalArgumentException("a pairing code starts with " + PREFIX);
        String rest = text.strip().substring(PREFIX.length());
        int hash = rest.indexOf('#');
        if (hash < 0) throw new IllegalArgumentException("a pairing code ends with the server's key, #SHA256:…");
        String authority = rest.substring(0, hash), fingerprint = rest.substring(hash + 1);
        String host;
        String port;
        if (authority.startsWith("[")) { // an IPv6 address
            int close = authority.indexOf(']');
            if (close < 0 || close + 1 >= authority.length() || authority.charAt(close + 1) != ':') {
                throw new IllegalArgumentException("a pairing code needs [address]:port");
            }
            host = authority.substring(1, close);
            port = authority.substring(close + 2);
        } else {
            int colon = authority.lastIndexOf(':');
            if (colon < 0) throw new IllegalArgumentException("a pairing code needs host:port");
            host = authority.substring(0, colon);
            port = authority.substring(colon + 1);
        }
        if (!port.matches("[0-9]{1,5}")) throw new IllegalArgumentException("a pairing code's port must be a number");
        return new Pairing(host, Integer.parseInt(port), fingerprint);
    }

    @Override
    public String toString() {
        return PREFIX + (host.contains(":") ? "[" + host + "]" : host) + ":" + port + "#" + fingerprint;
    }
}
