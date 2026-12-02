package portus.protocol.tls;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.util.List;

/**
 * The servers this client has accepted, one per line: {@code host:port fingerprint}. The
 * counterpart of SSH's known_hosts. A plain text file so that a person can read it and remove a
 * line when a server's key is deliberately replaced.
 */
public final class KnownServers {
    private final Path file;
    /** Set instead of a file: the one key accepted, for any address. */
    private final String only;

    /** The file the command-line client and the workbench share: {@code ~/.config/portus/known_servers}. */
    public static Path defaultFile() {
        return Path.of(System.getProperty("user.home"), ".config", "portus", "known_servers");
    }

    public KnownServers(Path file) {
        this.file = file;
        this.only = null;
    }

    private KnownServers(String only) {
        this.file = null;
        this.only = only;
    }

    /**
     * Accepts exactly one key and keeps no file: for a client that already knows whose key it
     * must see, because the same process made the server. Nothing can be added to it.
     */
    public static KnownServers only(String fingerprint) {
        if (fingerprint == null) throw new IllegalArgumentException("a fingerprint is required");
        return new KnownServers(fingerprint);
    }

    /** The file, or null for {@link #only}. */
    public Path file() {
        return file;
    }

    /** Where the recorded key is kept, for messages. */
    public String describe() {
        return file == null ? "this program's memory (the key of the server it started itself)" : file.toString();
    }

    /** The fingerprint recorded for this server, or null if it has never been accepted. */
    public synchronized String fingerprintOf(String host, int port) throws IOException {
        if (only != null) return only;
        if (!Files.exists(file)) return null;
        String key = host.toLowerCase(java.util.Locale.ROOT) + ":" + port;
        for (String line : Files.readAllLines(file, StandardCharsets.UTF_8)) {
            String[] parts = line.strip().split("\\s+");
            if (parts.length == 2 && parts[0].equals(key)) return parts[1];
        }
        return null;
    }

    /** The line number (from 1) of this server's entry, for error messages; 0 if absent. */
    public synchronized int lineOf(String host, int port) throws IOException {
        if (only != null || !Files.exists(file)) return 0;
        String key = host.toLowerCase(java.util.Locale.ROOT) + ":" + port;
        List<String> lines = Files.readAllLines(file, StandardCharsets.UTF_8);
        for (int i = 0; i < lines.size(); i++) {
            if (lines.get(i).strip().startsWith(key + " ")) return i + 1;
        }
        return 0;
    }

    /**
     * Removes this server's line, so the next connection asks about its key as on first
     * contact: for a key replaced on purpose (as {@code ssh-keygen -R} does for SSH). The file
     * is replaced whole, never left half written. Nothing happens if there is no such line.
     */
    public synchronized void forget(String host, int port) throws IOException {
        if (only != null) throw new IOException("this client accepts one key only and forgets nothing");
        if (!Files.exists(file)) return;
        String key = host.toLowerCase(java.util.Locale.ROOT) + ":" + port;
        List<String> lines = Files.readAllLines(file, StandardCharsets.UTF_8);
        List<String> kept = lines.stream().filter(line -> !line.strip().startsWith(key + " ")).toList();
        if (kept.size() == lines.size()) return;
        Path temporary = Files.createTempFile(file.toAbsolutePath().getParent(), "known_servers", ".new");
        try {
            Files.write(temporary, kept, StandardCharsets.UTF_8);
            try {
                Files.move(temporary, file, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
            } catch (AtomicMoveNotSupportedException e) {
                Files.move(temporary, file, StandardCopyOption.REPLACE_EXISTING);
            }
        } finally {
            Files.deleteIfExists(temporary);
        }
    }

    /**
     * Trusts {@code fingerprint} for this server before its first connection, as a pairing code
     * says. False, and nothing changed, if a different key is already trusted for it: replacing a
     * trusted key takes a deliberate {@link #forget} first.
     */
    public synchronized boolean pin(String host, int port, String fingerprint) throws IOException {
        String recorded = fingerprintOf(host, port);
        if (recorded == null) remember(host, port, fingerprint);
        return recorded == null || recorded.equals(fingerprint);
    }

    public synchronized void remember(String host, int port, String fingerprint) throws IOException {
        if (only != null) throw new IOException("this client accepts one key only and remembers no other");
        if (file.toAbsolutePath().getParent() != null) Files.createDirectories(file.toAbsolutePath().getParent());
        String line = host.toLowerCase(java.util.Locale.ROOT) + ":" + port + " " + fingerprint + "\n";
        Files.writeString(file, line, StandardCharsets.UTF_8, StandardOpenOption.CREATE, StandardOpenOption.APPEND);
    }
}
