package portus.server;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.UnknownHostException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashSet;
import java.util.Set;

/**
 * The server's own settings, from the same configuration file as the shares and grants
 * ({@link Policy}). One file is the whole description of a server: where it listens, which
 * key it proves itself with, whom it lets in, where it keeps its audit log, and its limits.
 *
 * <pre>
 * listen          ADDRESS:PORT  where to accept connections; default 127.0.0.1:3443.
 *                               0.0.0.0:PORT or [::]:PORT accepts them from the network.
 * key             PATH          the server's key (made with keygen)
 * passphrase-file PATH          its passphrase, on the first line; only the server's user may
 *                               read it. Without one the passphrase is asked for on the terminal.
 * authorized-keys PATH          the keys that may connect, and the user each one is
 * audit-log       PATH          the hash-chained record of everything done
 * audit-anchor    PATH          where the log's head is copied, so entries cut from its end show
 * anchor-every    N             anchor at least every N entries (default 100)
 * anchor-seconds  N             and within N seconds of a change (default 60)
 * health-key      PATH          a key for --health, with the server's passphrase; authorize it
 *                               in authorized-keys and grant it nothing
 * limit max-file-size     SIZE  bytes, or with K, M, G (default: none)
 * limit keep-free         SIZE  refuse an upload that would leave less free on its disk (default 1G)
 * limit max-connections   N     connections at once (default 8)
 * limit idle-timeout      SECONDS   (default 300)
 * limit partial-retention HOURS     how long an interrupted upload is kept for resume (default 24)
 * limit stop-grace        SECONDS   how long a stop waits for requests in progress (default 5)
 * </pre>
 * A relative PATH is relative to the configuration file's folder. Each statement may appear
 * once. Of these, only the authorized keys are read again while the server runs (as the shares
 * and grants are); the rest take effect when the server starts.
 */
public record ServerConfig(InetSocketAddress listen, Path key, Path passphraseFile, Path authorizedKeys,
                           Path auditLog, Path auditAnchor, int anchorEvery, long anchorSeconds, Path healthKey,
                           FileServer.Limits limits, long stopGraceSeconds) {

    /** The statements this class reads; {@link Policy} reads the rest of the file. */
    static final Set<String> KEYWORDS = Set.of("listen", "key", "passphrase-file", "authorized-keys", "audit-log",
            "audit-anchor", "anchor-every", "anchor-seconds", "health-key", "limit");

    public static final int DEFAULT_PORT = 3443;

    /** Where a client on this machine reaches the server: the loopback address if it listens on all of them. */
    public InetSocketAddress reachableLocally() {
        InetAddress address = listen.getAddress();
        if (address.isAnyLocalAddress()) address = InetAddress.getLoopbackAddress();
        return new InetSocketAddress(address, listen.getPort());
    }

    public static ServerConfig parse(Path file) throws IOException {
        if (!Files.isRegularFile(file)) throw new IOException("there is no configuration file at " + file.toAbsolutePath());
        Path folder = file.toAbsolutePath().getParent();
        InetSocketAddress listen = new InetSocketAddress(InetAddress.getLoopbackAddress(), DEFAULT_PORT);
        Path key = null, passphrase = null, authorized = null, audit = null, anchor = null, health = null;
        int anchorEvery = 100;
        long anchorSeconds = 60, stopGrace = 5;
        FileServer.Limits limits = FileServer.Limits.defaults();
        Set<String> seen = new HashSet<>();
        int number = 0;
        for (String line : Files.readAllLines(file, StandardCharsets.UTF_8)) {
            number++;
            String statement = line.strip();
            if (statement.isEmpty() || statement.startsWith("#")) continue;
            String[] words = statement.split("\\s+", 2);
            if (!KEYWORDS.contains(words[0])) continue; // a share, capacity or grant: Policy's
            try {
                if (words.length < 2) throw new IllegalArgumentException(words[0] + " needs a value");
                String value = words[1];
                String once = words[0].equals("limit") ? "limit " + value.split("\\s+")[0] : words[0];
                if (!seen.add(once)) throw new IllegalArgumentException(once + " is given twice");
                switch (words[0]) {
                    case "listen" -> listen = address(value);
                    case "key" -> key = folder.resolve(value);
                    case "passphrase-file" -> passphrase = folder.resolve(value);
                    case "authorized-keys" -> authorized = folder.resolve(value);
                    case "audit-log" -> audit = folder.resolve(value);
                    case "audit-anchor" -> anchor = folder.resolve(value);
                    case "health-key" -> health = folder.resolve(value);
                    case "anchor-every" -> anchorEvery = (int) number(value, 1, 1_000_000);
                    case "anchor-seconds" -> anchorSeconds = number(value, 1, 86_400);
                    case "limit" -> {
                        String[] parts = value.split("\\s+");
                        if (parts.length != 2) throw new IllegalArgumentException("expected: limit NAME VALUE");
                        FileServer.Limits l = limits;
                        switch (parts[0]) {
                            case "max-file-size" -> limits = new FileServer.Limits(l.helloMs(), l.frameMs(), l.idleSeconds(), l.stallMs(),
                                    l.minBytesPerSecond(), l.minTransferMs(), l.maxConnections(), Policy.size(parts[1]), l.maxNameBytes(),
                                    l.partialRetentionMs(), l.handshakeMs(), l.maxPendingPerSource(), l.maxPending(), l.revocationCheckMs(), l.keepFreeBytes());
                            case "max-connections" -> limits = new FileServer.Limits(l.helloMs(), l.frameMs(), l.idleSeconds(), l.stallMs(),
                                    l.minBytesPerSecond(), l.minTransferMs(), (int) number(parts[1], 1, 10_000), l.maxFileSize(), l.maxNameBytes(),
                                    l.partialRetentionMs(), l.handshakeMs(), l.maxPendingPerSource(), l.maxPending(), l.revocationCheckMs(), l.keepFreeBytes());
                            case "idle-timeout" -> limits = new FileServer.Limits(l.helloMs(), l.frameMs(), (int) number(parts[1], 10, 86_400), l.stallMs(),
                                    l.minBytesPerSecond(), l.minTransferMs(), l.maxConnections(), l.maxFileSize(), l.maxNameBytes(),
                                    l.partialRetentionMs(), l.handshakeMs(), l.maxPendingPerSource(), l.maxPending(), l.revocationCheckMs(), l.keepFreeBytes());
                            case "partial-retention" -> limits = new FileServer.Limits(l.helloMs(), l.frameMs(), l.idleSeconds(), l.stallMs(),
                                    l.minBytesPerSecond(), l.minTransferMs(), l.maxConnections(), l.maxFileSize(), l.maxNameBytes(),
                                    number(parts[1], 1, 24 * 365) * 3_600_000L, l.handshakeMs(), l.maxPendingPerSource(), l.maxPending(), l.revocationCheckMs(), l.keepFreeBytes());
                            case "keep-free" -> limits = new FileServer.Limits(l.helloMs(), l.frameMs(), l.idleSeconds(), l.stallMs(),
                                    l.minBytesPerSecond(), l.minTransferMs(), l.maxConnections(), l.maxFileSize(), l.maxNameBytes(),
                                    l.partialRetentionMs(), l.handshakeMs(), l.maxPendingPerSource(), l.maxPending(), l.revocationCheckMs(),
                                    Policy.size(parts[1]));
                            case "stop-grace" -> stopGrace = number(parts[1], 0, 600);
                            default -> throw new IllegalArgumentException("unknown limit \"" + parts[0]
                                    + "\" (max-file-size, keep-free, max-connections, idle-timeout, partial-retention, stop-grace)");
                        }
                    }
                    default -> throw new IllegalStateException(words[0]);
                }
            } catch (IllegalArgumentException | ArithmeticException e) {
                throw new IOException(file + ", line " + number + ": " + e.getMessage());
            }
        }
        StringBuilder missing = new StringBuilder();
        if (key == null) missing.append(", key");
        if (authorized == null) missing.append(", authorized-keys");
        if (audit == null) missing.append(", audit-log");
        if (!missing.isEmpty()) throw new IOException(file + ": missing " + missing.substring(2));
        if (anchor == null && seen.contains("anchor-every") || anchor == null && seen.contains("anchor-seconds")) {
            throw new IOException(file + ": anchor-every and anchor-seconds need an audit-anchor");
        }
        return new ServerConfig(listen, key, passphrase, authorized, audit, anchor, anchorEvery, anchorSeconds, health, limits, stopGrace);
    }

    /** ADDRESS:PORT with an IP address, not a name: a server must not wait on DNS to start. */
    static InetSocketAddress address(String text) {
        int colon = text.lastIndexOf(':');
        if (colon < 0) throw new IllegalArgumentException("expected ADDRESS:PORT, for example 127.0.0.1:" + DEFAULT_PORT);
        String host = text.substring(0, colon);
        int port = (int) number(text.substring(colon + 1), 0, 65_535);
        boolean v4 = host.matches("[0-9]{1,3}(\\.[0-9]{1,3}){3}");
        if (v4) for (String part : host.split("\\.")) if (Integer.parseInt(part) > 255) v4 = false;
        boolean v6 = host.startsWith("[") && host.endsWith("]") && host.substring(1, host.length() - 1).matches("[0-9A-Fa-f:.]+");
        if (!v4 && !v6) {
            throw new IllegalArgumentException("not an IP address: \"" + host + "\" (IPv6 goes in brackets, as in [::]:" + DEFAULT_PORT + ")");
        }
        try {
            return new InetSocketAddress(InetAddress.getByName(v6 ? host.substring(1, host.length() - 1) : host), port);
        } catch (UnknownHostException e) {
            throw new IllegalArgumentException("not an IP address: \"" + host + "\"");
        }
    }

    private static long number(String text, long min, long max) {
        if (!text.matches("[0-9]{1,9}")) throw new IllegalArgumentException("not a number: \"" + text + "\"");
        long value = Long.parseLong(text);
        if (value < min || value > max) throw new IllegalArgumentException(value + " is outside " + min + " to " + max);
        return value;
    }
}
