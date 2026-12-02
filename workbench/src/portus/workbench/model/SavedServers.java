package portus.workbench.model;

import java.util.ArrayList;
import java.util.List;

/**
 * The servers this app has connected to, each with the name the user gave it. The names are
 * kept on this device only: a server never sees or sends one, so a name says nothing about who
 * is at that address. The address is what is checked (its key is pinned by address).
 *
 * <p>Stored as one line per server, {@code host<TAB>port<TAB>name}, newest first.
 */
public final class SavedServers {
    /** How long a name may be, in characters. */
    public static final int MAX_NAME = 40;
    /** How many servers are kept; the oldest goes first. */
    public static final int MAX_SERVERS = 20;

    /** One server: where it is, and its name, which may be empty. */
    public record Saved(String host, int port, String name) {
        public String address() {
            return host + ":" + port;
        }

        /** The name if it has one, else its address. */
        public String shown() {
            return name.isEmpty() ? address() : name;
        }
    }

    private SavedServers() {
    }

    /** A name as typed, made safe to keep and show: one line, no control characters, trimmed, at most {@link #MAX_NAME} characters. */
    public static String cleanName(String typed) {
        if (typed == null) return "";
        StringBuilder out = new StringBuilder();
        typed.codePoints().forEach(c -> {
            if (Character.isISOControl(c) || Character.getType(c) == Character.FORMAT
                    || Character.getType(c) == Character.LINE_SEPARATOR || Character.getType(c) == Character.PARAGRAPH_SEPARATOR) {
                out.append(' ');
            } else {
                out.appendCodePoint(c);
            }
        });
        String name = out.toString().strip().replaceAll(" {2,}", " ");
        if (name.codePointCount(0, name.length()) > MAX_NAME) name = name.substring(0, name.offsetByCodePoints(0, MAX_NAME)).strip();
        return name;
    }

    /** What {@link #format} wrote; lines it can't read are left out. */
    public static List<Saved> parse(String stored) {
        List<Saved> servers = new ArrayList<>();
        if (stored == null) return servers;
        for (String line : stored.split("\n")) {
            String[] fields = line.split("\t", 3);
            if (fields.length < 2 || fields[0].isBlank()) continue;
            try {
                int port = Integer.parseInt(fields[1]);
                if (port < 1 || port > 65535) continue;
                Saved s = new Saved(fields[0], port, fields.length == 3 ? cleanName(fields[2]) : "");
                if (find(servers, s.host(), s.port()) < 0 && servers.size() < MAX_SERVERS) servers.add(s);
            } catch (NumberFormatException ignored) {
            }
        }
        return servers;
    }

    public static String format(List<Saved> servers) {
        StringBuilder out = new StringBuilder();
        for (Saved s : servers) {
            if (s.host().contains("\t") || s.host().contains("\n")) continue;
            out.append(s.host()).append('\t').append(s.port()).append('\t').append(cleanName(s.name())).append('\n');
        }
        return out.toString();
    }

    /** {@code servers} with this one first; its name kept unless {@code name} is given (null keeps it, "" clears it). */
    public static List<Saved> used(List<Saved> servers, String host, int port, String name) {
        int at = find(servers, host, port);
        String kept = name != null ? cleanName(name) : at >= 0 ? servers.get(at).name() : "";
        List<Saved> next = new ArrayList<>();
        next.add(new Saved(host, port, kept));
        for (int i = 0; i < servers.size() && next.size() < MAX_SERVERS; i++) {
            if (i != at) next.add(servers.get(i));
        }
        return next;
    }

    /** {@code servers} with this one renamed, where it is in the list; unchanged if it isn't there. */
    public static List<Saved> renamed(List<Saved> servers, String host, int port, String name) {
        int at = find(servers, host, port);
        if (at < 0) return servers;
        List<Saved> next = new ArrayList<>(servers);
        next.set(at, new Saved(host, port, cleanName(name)));
        return next;
    }

    /** {@code servers} without this one. */
    public static List<Saved> forgotten(List<Saved> servers, String host, int port) {
        List<Saved> next = new ArrayList<>(servers);
        int at = find(next, host, port);
        if (at >= 0) next.remove(at);
        return next;
    }

    /** The saved server at this address, or null. */
    public static Saved at(List<Saved> servers, String host, int port) {
        int i = find(servers, host, port);
        return i < 0 ? null : servers.get(i);
    }

    private static int find(List<Saved> servers, String host, int port) {
        for (int i = 0; i < servers.size(); i++) {
            Saved s = servers.get(i);
            if (s.host().equalsIgnoreCase(host) && s.port() == port) return i;
        }
        return -1;
    }
}
