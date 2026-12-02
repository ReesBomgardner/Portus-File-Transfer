package portus.server;

import portus.protocol.SafeText;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Consumer;
import java.util.regex.Pattern;

/**
 * The keys this server accepts, one per line: {@code fingerprint user}. Blank lines and lines
 * starting with {@code #} are ignored. A plain file, read again for every connection, so adding
 * or removing a line takes effect without a restart (ADR-0002, decisions 6 and 7).
 *
 * <p>A fingerprint is {@code SHA256:} and the 43 base64 characters of a SHA-256 hash, exactly as
 * keygen prints it. Any other line authorizes nobody and is reported: a line that is nearly
 * right looks, to the person who pasted it, like a key that was added. A bad line does not
 * stop the other lines from being read, and the previous version of the file is never kept in
 * its place: removing a key must take effect even when the same edit breaks another line.
 */
public final class AuthorizedKeys {
    private static final Pattern FINGERPRINT = Pattern.compile("SHA256:[A-Za-z0-9+/]{43}");
    private static final Pattern USER = Pattern.compile("[A-Za-z0-9._-]{1,64}");

    private final Path file;
    /** Set instead of a file: the keys accepted, for as long as the server runs. */
    private final Map<String, String> fixed;
    /** Accepted besides the file's lines: a key the program that runs the server made for itself. */
    private final Map<String, String> extra;
    private final Consumer<List<String>> problems;
    private List<String> lastReported = List.of();

    /** Reports nothing: for reading the list in tests and tools. */
    public AuthorizedKeys(Path file) {
        this(file, ignored -> { });
    }

    /**
     * @param problems told the lines that were refused, each as {@code line N ...: why}, once
     *                 for each version of the file that has any: not once per connection
     */
    public AuthorizedKeys(Path file, Consumer<List<String>> problems) {
        this.file = file;
        this.fixed = null;
        this.extra = Map.of();
        this.problems = problems;
    }

    private AuthorizedKeys(Path file, Map<String, String> extra, Consumer<List<String>> problems) {
        this.file = file;
        this.fixed = null;
        this.extra = extra;
        this.problems = problems;
    }

    /**
     * The file's keys, read again each time, and {@code extra} as well: for the app that shares
     * its computer, whose own key is made at start and must never be written to the file. An
     * extra key overrides a line of the file with the same fingerprint.
     */
    public static AuthorizedKeys withExtra(Path file, Map<String, String> extra, Consumer<List<String>> problems) {
        for (Map.Entry<String, String> each : extra.entrySet()) {
            String why = whyRefused(new String[]{each.getKey(), each.getValue()});
            if (why != null) throw new IllegalArgumentException(why);
        }
        return new AuthorizedKeys(file, Map.copyOf(extra), problems);
    }

    private AuthorizedKeys(Map<String, String> fixed) {
        this.file = null;
        this.fixed = fixed;
        this.extra = Map.of();
        this.problems = ignored -> { };
    }

    /**
     * A list that is given once and read from no file: fingerprint to user name. For a server
     * whose only clients are made by the program that starts it. Each entry must be what a
     * line of the file would have to be.
     */
    public static AuthorizedKeys fixed(Map<String, String> users) {
        for (Map.Entry<String, String> each : users.entrySet()) {
            String why = whyRefused(new String[]{each.getKey(), each.getValue()});
            if (why != null) throw new IllegalArgumentException(why);
        }
        return new AuthorizedKeys(Map.copyOf(users));
    }

    /** Fingerprint to user name, as the file reads right now. A missing file authorizes nobody. */
    public Map<String, String> load() throws IOException {
        if (fixed != null) return fixed;
        Map<String, String> users = new LinkedHashMap<>();
        List<String> refused = new ArrayList<>();
        List<String> lines;
        try {
            lines = Files.readAllLines(file, StandardCharsets.UTF_8);
        } catch (NoSuchFileException e) {
            report(List.of());
            users.putAll(extra);
            return users;
        }
        for (int number = 1; number <= lines.size(); number++) {
            String trimmed = lines.get(number - 1).strip();
            if (trimmed.isEmpty() || trimmed.startsWith("#")) continue;
            String[] parts = trimmed.split("\\s+");
            String why = whyRefused(parts);
            if (why == null && users.containsKey(parts[0])) {
                why = "this key is already listed, for user " + users.get(parts[0]) + "; a key belongs to one user";
            }
            if (why == null) {
                users.put(parts[0], parts[1]);
            } else {
                String shown = SafeText.escape(trimmed);
                refused.add("line " + number + " (" + (shown.length() > 100 ? shown.substring(0, 100) + "…" : shown) + "): " + why);
            }
        }
        report(refused);
        users.putAll(extra);
        return users;
    }

    /** Null if {@code fingerprint} is one a line of the file can hold; otherwise why not, as said for a line. */
    public static String whyNotAFingerprint(String fingerprint) {
        return whyRefused(new String[]{fingerprint, "user"});
    }

    /** Null if the line is {@code SHA256:<43 base64 characters> <user>}. */
    private static String whyRefused(String[] parts) {
        if (parts.length != 2) return "expected two fields, a fingerprint and a user name, but found " + parts.length;
        String key = parts[0];
        if (!FINGERPRINT.matcher(key).matches()) {
            if (key.startsWith("SHA256:SHA256:")) return "the fingerprint starts with SHA256: twice";
            if (!key.startsWith("SHA256:")) return "the fingerprint does not start with SHA256:";
            String body = key.substring("SHA256:".length());
            if (body.length() != 43) return "the fingerprint has " + body.length() + " characters after SHA256: where it must have 43";
            return "the fingerprint has a character that is not base64 (A-Z a-z 0-9 + /)";
        }
        // 43 characters carry 258 bits and a hash has 256: the last character's low two bits are
        // zero in every real fingerprint. One that differs there was mistyped and can never match.
        String body = key.substring("SHA256:".length());
        boolean canonical;
        try {
            canonical = Base64.getEncoder().withoutPadding().encodeToString(Base64.getDecoder().decode(body)).equals(body);
        } catch (IllegalArgumentException e) {
            canonical = false;
        }
        if (!canonical) return "the fingerprint's last character is not one a SHA-256 fingerprint can end with";
        if (!USER.matcher(parts[1]).matches()) return "the user name must be 1 to 64 of A-Z a-z 0-9 . _ -";
        return null;
    }

    private synchronized void report(List<String> refused) {
        if (refused.equals(lastReported)) return;
        lastReported = List.copyOf(refused);
        if (!refused.isEmpty()) problems.accept(lastReported);
    }
}
