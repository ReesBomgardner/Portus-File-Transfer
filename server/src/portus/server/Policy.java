package portus.server;

import portus.protocol.Names;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.BasicFileAttributes;
import java.util.ArrayList;
import java.util.Collection;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.function.Consumer;
import java.util.function.Supplier;

/**
 * Who may use which share (ADR-0003): the shares the server has, and for each user the shares
 * they are granted, read-only or read-write. Immutable; a changed configuration is a new Policy.
 *
 * <p>Nothing is reachable by default. A share nobody is granted is served to nobody.
 *
 * <p>The configuration file, one statement per line ({@code #} starts a comment):
 * <pre>
 * share    NAME PATH            a directory to serve; PATH runs to the end of the line
 * capacity NAME SIZE            a limit on the share's total size: bytes, or with K, M, G
 * hard-links NAME allow         serve files that have other names too (hard links)
 * grant    USER NAME ro|rw      USER as in the authorized-keys file, or * for every user
 * </pre>
 * A file with another name is not served unless its share allows it: the other name can be
 * outside the share, put there by anyone who can write into it on the server. Allow it for a
 * share only you write to, such as a media library whose tools link their downloads into it.
 * The same file holds the server's own settings ({@link ServerConfig}); this class skips them.
 * A user's private folder is a share granted to that user alone, and its capacity is their quota.
 */
public final class Policy {
    /** The user name that stands for every authorized user. */
    public static final String EVERYONE = "*";

    private record Definition(String name, Path root, long capacity, boolean hardLinks) {
    }

    private final Map<String, Definition> shares = new TreeMap<>(Names::compare);
    /** user -> share name -> may write */
    private final Map<String, Map<String, Boolean>> grants = new HashMap<>();
    private final List<String> warnings = new ArrayList<>();

    /** Things in the configuration that are allowed but that its author should be told about. */
    public List<String> warnings() {
        return List.copyOf(warnings);
    }

    private Policy() {
    }

    public static Builder builder() {
        return new Builder();
    }

    public static final class Builder {
        private final Policy policy = new Policy();

        public Builder share(String name, Path root, long capacity) {
            String normalized = Names.normalize(name);
            String why = Names.whyInvalid(normalized, Names.MAX_SHARE_NAME_BYTES);
            if (why != null) throw new IllegalArgumentException("share name: " + why);
            if (capacity < 0) throw new IllegalArgumentException("a capacity can't be negative");
            Path absolute = root.toAbsolutePath().normalize();
            if (policy.shares.containsKey(normalized)) throw new IllegalArgumentException("share " + name + " is defined twice");
            for (Definition other : policy.shares.values()) {
                // Two shares over one directory, or one inside another, would each count the
                // other's files and staging area: quotas would mean nothing.
                if (absolute.startsWith(other.root()) || other.root().startsWith(absolute)) {
                    throw new IllegalArgumentException("shares " + other.name() + " and " + name + " overlap on disk");
                }
            }
            policy.shares.put(normalized, new Definition(normalized, absolute, capacity, false));
            return this;
        }

        public Builder capacity(String name, long capacity) {
            Definition share = policy.shares.get(Names.normalize(name));
            if (share == null) throw new IllegalArgumentException("capacity for a share that is not defined: " + name);
            if (capacity < 0) throw new IllegalArgumentException("a capacity can't be negative");
            policy.shares.put(share.name(), new Definition(share.name(), share.root(), capacity, share.hardLinks()));
            return this;
        }

        public Builder allowHardLinks(String name) {
            Definition share = policy.shares.get(Names.normalize(name));
            if (share == null) throw new IllegalArgumentException("hard-links for a share that is not defined: " + name);
            policy.shares.put(share.name(), new Definition(share.name(), share.root(), share.capacity(), true));
            return this;
        }

        public Builder grant(String user, String share, boolean writable) {
            String normalized = Names.normalize(share);
            if (!policy.shares.containsKey(normalized)) throw new IllegalArgumentException("grant for a share that is not defined: " + share);
            if (!user.equals(EVERYONE) && !user.matches("[A-Za-z0-9._-]{1,64}")) {
                throw new IllegalArgumentException("not a user name: " + user);
            }
            Map<String, Boolean> forUser = policy.grants.computeIfAbsent(user, u -> new HashMap<>());
            if (forUser.containsKey(normalized)) throw new IllegalArgumentException(user + " is granted " + share + " twice");
            forUser.put(normalized, writable);
            if (user.equals(EVERYONE) && writable) {
                policy.warnings.add("share " + share + " is granted read-write to every authorized user: anyone with a key"
                        + " can change, replace and delete everything in it");
            }
            return this;
        }

        public Policy build() {
            return policy;
        }
    }

    /**
     * The share as {@code user} may use it, or null. Null means "no such share" and "not granted"
     * alike: the caller must not be able to tell which, so neither can anything built on this.
     */
    public FileServer.Share lookup(String user, String shareName) {
        String name = Names.normalize(shareName);
        Boolean own = grants.getOrDefault(user, Map.of()).get(name);
        Boolean everyone = grants.getOrDefault(EVERYONE, Map.of()).get(name);
        if (own == null && everyone == null) return null;
        Definition share = shares.get(name);
        boolean writable = Boolean.TRUE.equals(own) || Boolean.TRUE.equals(everyone);
        return new FileServer.Share(share.name(), share.root(), writable, share.capacity(), share.hardLinks());
    }

    /** Every share {@code user} is granted, in protocol order. */
    public List<FileServer.Share> sharesOf(String user) {
        List<FileServer.Share> result = new ArrayList<>();
        for (String name : shares.keySet()) {
            FileServer.Share share = lookup(user, name);
            if (share != null) result.add(share);
        }
        return result;
    }

    /** Every share, whoever may use it; for preparing directories at start. */
    public Collection<FileServer.Share> all() {
        List<FileServer.Share> result = new ArrayList<>();
        for (Definition d : shares.values()) result.add(new FileServer.Share(d.name(), d.root(), false, d.capacity(), d.hardLinks()));
        return result;
    }

    // ------------------------------------------------------------------ the configuration file

    public static Policy parse(Path file) throws IOException {
        Builder builder = builder();
        int number = 0;
        for (String line : Files.readAllLines(file, StandardCharsets.UTF_8)) {
            number++;
            String statement = line.strip();
            if (statement.isEmpty() || statement.startsWith("#")) continue;
            if (ServerConfig.KEYWORDS.contains(statement.split("\\s+", 2)[0])) continue; // the server's own settings
            try {
                String[] words = statement.split("\\s+", 3);
                if (!List.of("share", "capacity", "hard-links", "grant").contains(words[0])) {
                    throw new IllegalArgumentException("unknown statement \"" + words[0] + "\"");
                }
                if (words.length < 3) throw new IllegalArgumentException("expected three parts");
                switch (words[0]) {
                    case "share" -> builder.share(words[1], file.toAbsolutePath().getParent().resolve(words[2]), 0);
                    case "capacity" -> builder.capacity(words[1], size(words[2]));
                    case "hard-links" -> {
                        if (!words[2].equals("allow")) throw new IllegalArgumentException("expected: hard-links SHARE allow");
                        builder.allowHardLinks(words[1]);
                    }
                    case "grant" -> {
                        String[] rest = words[2].split("\\s+");
                        if (rest.length != 2 || !(rest[1].equals("ro") || rest[1].equals("rw"))) {
                            throw new IllegalArgumentException("expected: grant USER SHARE ro|rw");
                        }
                        builder.grant(words[1], rest[0], rest[1].equals("rw"));
                    }
                    default -> throw new IllegalArgumentException("unknown statement \"" + words[0] + "\"");
                }
            } catch (IllegalArgumentException e) {
                throw new IOException(file + ", line " + number + ": " + e.getMessage());
            }
        }
        return builder.build();
    }

    static long size(String text) {
        long unit = 1;
        String digits = text;
        if (!text.isEmpty()) {
            switch (Character.toUpperCase(text.charAt(text.length() - 1))) {
                case 'K' -> unit = 1L << 10;
                case 'M' -> unit = 1L << 20;
                case 'G' -> unit = 1L << 30;
                default -> {
                }
            }
            if (unit != 1) digits = text.substring(0, text.length() - 1);
        }
        if (!digits.matches("[0-9]{1,15}")) throw new IllegalArgumentException("not a size: " + text);
        return Math.multiplyExact(Long.parseLong(digits), unit);
    }

    /**
     * The policy in a file, read again whenever the file changes, so a grant added or removed
     * takes effect on the next request without a restart. A file that stops parsing leaves the
     * last good policy in force and is reported, once per broken version; it never opens access.
     */
    public static final class FromFile implements Supplier<Policy> {
        private final Path file;
        private final Consumer<String> problems;
        private Policy current;
        private String seen;

        public FromFile(Path file, Consumer<String> problems) throws IOException {
            this.file = file;
            this.problems = problems;
            this.current = parse(file);
            this.seen = stamp();
            for (String warning : current.warnings()) problems.accept("configuration WARNING: " + warning);
        }

        private String stamp() throws IOException {
            BasicFileAttributes a = Files.readAttributes(file, BasicFileAttributes.class);
            return a.lastModifiedTime().toMillis() + ":" + a.size() + ":" + a.fileKey();
        }

        /**
         * Reads the file at the next request even if its time and size look unchanged: for a
         * program that has just written it, on a filesystem whose times are coarse.
         */
        public synchronized void reload() {
            seen = null;
        }

        @Override
        public synchronized Policy get() {
            try {
                String now = stamp();
                if (!now.equals(seen)) {
                    seen = now;
                    current = parse(file);
                    problems.accept("configuration reloaded from " + file);
                    for (String warning : current.warnings()) problems.accept("configuration WARNING: " + warning);
                }
            } catch (IOException e) {
                problems.accept("configuration NOT reloaded, the previous one stays in force: " + e.getMessage());
            }
            return current;
        }
    }
}
