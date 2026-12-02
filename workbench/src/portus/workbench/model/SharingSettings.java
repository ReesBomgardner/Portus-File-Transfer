package portus.workbench.model;

import portus.protocol.tls.Identity;
import portus.protocol.Names;
import portus.server.AuthorizedKeys;
import portus.server.Policy;
import portus.server.ServerConfig;
import portus.server.FileServer;

import java.io.IOException;
import java.net.InetAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * What This Computer shares, and with whom. Kept in the app's data folder as the
 * files the server itself reads, {@code portus.conf} and {@code authorized_keys},
 * so that {@code portus-server --config portus.conf} runs the same server without the app.
 * No passphrase file is written: the server key's passphrase is asked for each time sharing
 * is turned on.
 *
 * <p>A device is a line of {@code authorized_keys}: its key's fingerprint and its name, which
 * is the user name the server records it under. What a device may use is the
 * {@code grant} lines for that name. The app's own key, made each time sharing starts, is the
 * user {@link #APP_USER}, granted every folder; it is never written to {@code authorized_keys}.
 *
 * <p>Every change is checked as the server would check it before anything is written, and each
 * file is replaced whole, never edited in place: a server reading it sees the old file or the
 * new one. The configuration is written before the keys, so a removed device loses its grants
 * before its key, and a new device has its grants before it can connect.
 */
public final class SharingSettings {
    /** The name the app's own connection is recorded under. Not a name a device can have. */
    public static final String APP_USER = "this-computer";
    /** The first shared folder: This Computer's folder, the one the app shows. */
    public static final String FIRST_FOLDER = "files";
    private static final Pattern DEVICE_NAME = Pattern.compile("[A-Za-z0-9._-]{1,64}");
    private static final Pattern FINGERPRINT = Pattern.compile("SHA256:[A-Za-z0-9+/]{43}");

    public enum Access {
        NONE("No access"), READ("Read only"), WRITE("Read and write");

        public final String label;

        Access(String label) {
            this.label = label;
        }

        @Override
        public String toString() {
            return label;
        }
    }

    public record Folder(String name, Path path) {
    }

    /** A device allowed to connect: its key's fingerprint, its name, and what it may use, by folder name. */
    public record Device(String name, String fingerprint, Map<String, Access> access) {
        public Device {
            access = Map.copyOf(access);
        }

        public Access accessTo(String folder) {
            return access.getOrDefault(folder, Access.NONE);
        }
    }

    private final Path folder;
    private boolean homeNetwork = true;
    private int port = ServerConfig.DEFAULT_PORT;
    private final List<Folder> folders = new ArrayList<>();
    private final List<Device> devices = new ArrayList<>();

    private SharingSettings(Path folder) {
        this.folder = folder;
    }

    /** Where the app keeps its sharing files. */
    public static Path defaultFolder() {
        return AppData.home().resolve("sharing");
    }

    /**
     * The settings in {@code folder}, or the defaults if nothing has been written there yet:
     * reachable on the home network, port 3443, {@code firstFolder} shared as "files", no
     * devices. The first folder is always This Computer's folder: if it has moved, the
     * settings say so (and are written at the next change).
     */
    public static SharingSettings load(Path folder, Path firstFolder) throws IOException {
        SharingSettings settings = new SharingSettings(folder);
        if (!Files.exists(settings.config())) {
            settings.folders.add(new Folder(FIRST_FOLDER, firstFolder.toAbsolutePath().normalize()));
            return settings;
        }
        ServerConfig server = ServerConfig.parse(settings.config());
        settings.homeNetwork = server.listen().getAddress().isAnyLocalAddress();
        settings.port = server.listen().getPort();
        Policy policy = Policy.parse(settings.config());
        for (FileServer.Share share : policy.all()) {
            Path path = share.name().equals(FIRST_FOLDER) ? firstFolder.toAbsolutePath().normalize() : share.root();
            settings.folders.add(new Folder(share.name(), path));
        }
        if (settings.folders.stream().noneMatch(f -> f.name().equals(FIRST_FOLDER))) {
            settings.folders.add(0, new Folder(FIRST_FOLDER, firstFolder.toAbsolutePath().normalize()));
        }
        Map<String, String> keys = new AuthorizedKeys(settings.authorizedKeys()).load();
        for (Map.Entry<String, String> key : keys.entrySet()) {
            if (key.getValue().equals(APP_USER)) continue;
            Map<String, Access> access = new LinkedHashMap<>();
            for (Folder shared : settings.folders) {
                FileServer.Share granted = policy.lookup(key.getValue(), shared.name());
                access.put(shared.name(), granted == null ? Access.NONE : granted.writable() ? Access.WRITE : Access.READ);
            }
            settings.devices.add(new Device(key.getValue(), key.getKey(), access));
        }
        return settings;
    }

    // ------------------------------------------------------------------ the files

    public Path folder() {
        return folder;
    }

    public Path config() {
        return folder.resolve("portus.conf");
    }

    public Path authorizedKeys() {
        return folder.resolve("authorized_keys");
    }

    public Path serverKey() {
        return folder.resolve("server.p12");
    }

    public Path auditLog() {
        return folder.resolve("audit.log");
    }

    // ------------------------------------------------------------------ reading

    public boolean homeNetwork() {
        return homeNetwork;
    }

    public int port() {
        return port;
    }

    public List<Folder> folders() {
        return List.copyOf(folders);
    }

    public List<Device> devices() {
        return List.copyOf(devices);
    }

    // ------------------------------------------------------------------ changing (each one written at once)

    public void setReach(boolean homeNetwork, int port) throws IOException {
        if (port < 1 || port > 65_535) throw new IllegalArgumentException("a port is between 1 and 65535");
        boolean wasHome = this.homeNetwork;
        int wasPort = this.port;
        this.homeNetwork = homeNetwork;
        this.port = port;
        try {
            save();
        } catch (IOException | RuntimeException e) {
            this.homeNetwork = wasHome;
            this.port = wasPort;
            throw e;
        }
    }

    /** This Computer's folder moved: the first shared folder goes with it. */
    public void setFirstFolder(Path path) throws IOException {
        int at = indexOf(FIRST_FOLDER);
        Folder was = folders.get(at);
        folders.set(at, new Folder(FIRST_FOLDER, path.toAbsolutePath().normalize()));
        undoing(() -> folders.set(at, was));
    }

    /**
     * Shares {@code path} under a name made from its own, which no device may use until it is
     * given access. Returns the name.
     */
    public String addFolder(Path path) throws IOException {
        Path absolute = path.toAbsolutePath().normalize();
        String text = absolute.toString();
        if (!text.equals(text.strip()) || text.contains("\n") || text.contains("\r")) {
            throw new IllegalArgumentException("a folder whose path starts or ends with a space, or has a line break, can't be shared");
        }
        if (!Files.isDirectory(absolute)) throw new IllegalArgumentException(absolute + " is not a folder");
        String name = nameFor(absolute);
        folders.add(new Folder(name, absolute));
        undoing(() -> folders.remove(folders.size() - 1));
        return name;
    }

    /** Stops sharing a folder. The first one, This Computer's folder, is always shared. */
    public void removeFolder(String name) throws IOException {
        if (name.equals(FIRST_FOLDER)) throw new IllegalArgumentException("This Computer's own folder is always shared");
        int at = indexOf(name);
        Folder was = folders.remove(at);
        List<Device> before = List.copyOf(devices);
        devices.replaceAll(d -> {
            Map<String, Access> access = new LinkedHashMap<>(d.access());
            access.remove(name);
            return new Device(d.name(), d.fingerprint(), access);
        });
        undoing(() -> {
            folders.add(at, was);
            devices.clear();
            devices.addAll(before);
        });
    }

    /**
     * Allows the key on {@code line} to connect: a line as keygen or the app prints it,
     * {@code SHA256:... name}, or just the fingerprint. The device gets read and write access
     * to the first folder and none to the others. Returns the device added.
     */
    public Device addDevice(String line) throws IOException {
        String text = line == null ? "" : line.strip();
        Matcher found = FINGERPRINT.matcher(text);
        if (!found.find()) {
            throw new IllegalArgumentException("no key fingerprint found: paste the whole line the other device shows,"
                    + " starting with SHA256:");
        }
        String fingerprint = found.group();
        String rest = text.substring(found.end()).strip();
        String why = AuthorizedKeys.whyNotAFingerprint(fingerprint);
        if (why != null) throw new IllegalArgumentException(why);
        for (Device device : devices) {
            if (device.fingerprint().equals(fingerprint)) {
                throw new IllegalArgumentException("this key is already allowed, as " + device.name());
            }
        }
        String wanted = rest.isEmpty() ? "device" : rest.split("\\s+")[0];
        String name = uniqueDeviceName(DEVICE_NAME.matcher(wanted).matches() && !wanted.equals(APP_USER) ? wanted : "device");
        Map<String, Access> access = new LinkedHashMap<>();
        for (Folder shared : folders) access.put(shared.name(), shared.name().equals(FIRST_FOLDER) ? Access.WRITE : Access.NONE);
        Device added = new Device(name, fingerprint, access);
        devices.add(added);
        undoing(() -> devices.remove(devices.size() - 1));
        return added;
    }

    /** The device can no longer connect; one connected now is cut off within a second. */
    public void removeDevice(String fingerprint) throws IOException {
        int at = indexOfDevice(fingerprint);
        Device was = devices.remove(at);
        undoing(() -> devices.add(at, was));
    }

    public void renameDevice(String fingerprint, String name) throws IOException {
        String why = whyNotADeviceName(name, fingerprint);
        if (why != null) throw new IllegalArgumentException(why);
        int at = indexOfDevice(fingerprint);
        Device was = devices.get(at);
        devices.set(at, new Device(name, was.fingerprint(), was.access()));
        undoing(() -> devices.set(at, was));
    }

    public void setAccess(String fingerprint, String folderName, Access access) throws IOException {
        indexOf(folderName);
        int at = indexOfDevice(fingerprint);
        Device was = devices.get(at);
        Map<String, Access> changed = new LinkedHashMap<>(was.access());
        changed.put(folderName, access);
        devices.set(at, new Device(was.name(), was.fingerprint(), changed));
        undoing(() -> devices.set(at, was));
    }

    /** Null if {@code name} can be the name of the device with {@code fingerprint}; otherwise why not. */
    public String whyNotADeviceName(String name, String fingerprint) {
        if (name == null || !DEVICE_NAME.matcher(name).matches()) {
            return "a device name is 1 to 64 letters, digits, '.', '_' or '-', with no spaces";
        }
        if (name.equals(APP_USER)) return "\"" + APP_USER + "\" is the name of this computer's own connection";
        for (Device device : devices) {
            if (device.name().equals(name) && !device.fingerprint().equals(fingerprint)) {
                return "another device is already named " + name;
            }
        }
        return null;
    }

    // ------------------------------------------------------------------ writing

    /** The configuration file's text for these settings. */
    public String configText() {
        StringBuilder text = new StringBuilder();
        text.append("# Portus sharing, written by the Portus app (Settings, Sharing). The app rewrites this file\n");
        text.append("# whenever its sharing settings change. The same server without the app:\n");
        text.append("#   portus-server --config ").append(config().toAbsolutePath()).append('\n');
        text.append("# It asks for the server key's passphrase: none is stored.\n\n");
        text.append("listen ").append(homeNetwork ? "0.0.0.0" : InetAddress.getLoopbackAddress().getHostAddress())
                .append(':').append(port).append('\n');
        text.append("key server.p12\n");
        text.append("authorized-keys authorized_keys\n");
        text.append("audit-log audit.log\n");
        text.append("audit-anchor anchors.txt\n\n");
        for (Folder shared : folders) text.append("share ").append(shared.name()).append(' ').append(shared.path()).append('\n');
        text.append('\n');
        for (Folder shared : folders) text.append("grant ").append(APP_USER).append(' ').append(shared.name()).append(" rw\n");
        for (Device device : devices) {
            for (Folder shared : folders) {
                Access access = device.accessTo(shared.name());
                if (access == Access.NONE) continue;
                text.append("grant ").append(device.name()).append(' ').append(shared.name())
                        .append(access == Access.WRITE ? " rw" : " ro").append('\n');
            }
        }
        return text.toString();
    }

    /** The authorized-keys file's text for these settings. */
    public String authorizedKeysText() {
        StringBuilder text = new StringBuilder();
        text.append("# The devices allowed to connect, written by the Portus app (Settings, Sharing).\n");
        for (Device device : devices) text.append(device.fingerprint()).append(' ').append(device.name()).append('\n');
        return text.toString();
    }

    /** Writes both files, after checking that the server would read them as meant. */
    public void save() throws IOException {
        String config = configText();
        String keys = authorizedKeysText();
        check(config);
        Files.createDirectories(folder);
        replace(config(), config);
        replace(authorizedKeys(), keys);
    }

    /** Reads the text back as the server will, so a mistake is found here and not by the server. */
    private void check(String config) throws IOException {
        Path scratch = Files.createTempFile("portus-sharing", ".conf");
        try {
            Files.writeString(scratch, config, StandardCharsets.UTF_8);
            Policy policy;
            try {
                policy = Policy.parse(scratch);
            } catch (IOException e) {
                // "<scratch file>, line N: why": only the why means anything here.
                String message = String.valueOf(e.getMessage());
                int colon = message.indexOf(": ");
                throw new IllegalArgumentException(colon < 0 ? message : message.substring(colon + 2));
            }
            for (Device device : devices) {
                for (Folder shared : folders) {
                    FileServer.Share granted = policy.lookup(device.name(), shared.name());
                    Access meant = device.accessTo(shared.name());
                    Access read = granted == null ? Access.NONE : granted.writable() ? Access.WRITE : Access.READ;
                    if (read != meant) throw new IOException("the configuration would not say what was meant for " + device.name());
                }
            }
        } finally {
            Files.deleteIfExists(scratch);
        }
    }

    private static void replace(Path file, String text) throws IOException {
        Path temporary = file.resolveSibling("." + file.getFileName() + ".new");
        Files.deleteIfExists(temporary);
        Files.writeString(temporary, text, StandardCharsets.UTF_8);
        Identity.makePrivate(temporary);
        for (int attempt = 1; ; attempt++) {
            try {
                Files.move(temporary, file, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
                return;
            } catch (AtomicMoveNotSupportedException e) {
                Files.move(temporary, file, StandardCopyOption.REPLACE_EXISTING);
                return;
            } catch (java.nio.file.AccessDeniedException e) {
                // Windows refuses to replace a file another program has open without delete
                // sharing (a virus scanner, an editor); the server's own reads allow it.
                if (attempt == 5) throw e;
                try {
                    Thread.sleep(40L * attempt);
                } catch (InterruptedException interrupted) {
                    Thread.currentThread().interrupt();
                    throw e;
                }
            }
        }
    }

    private interface Undo {
        void run();
    }

    /** Saves; if that fails, puts things back as they were, so what is shown is what is written. */
    private void undoing(Undo undo) throws IOException {
        try {
            save();
        } catch (IOException | RuntimeException e) {
            undo.run();
            throw e;
        }
    }

    private int indexOf(String folderName) {
        for (int i = 0; i < folders.size(); i++) if (folders.get(i).name().equals(folderName)) return i;
        throw new IllegalArgumentException("no shared folder is named " + folderName);
    }

    private int indexOfDevice(String fingerprint) {
        for (int i = 0; i < devices.size(); i++) if (devices.get(i).fingerprint().equals(fingerprint)) return i;
        throw new IllegalArgumentException("no device has the key " + fingerprint);
    }

    /** A share name for a folder: its own name with spaces as '-', made unique with a number. */
    private String nameFor(Path path) {
        Path last = path.getFileName();
        String base = Names.normalize(last == null ? "folder" : last.toString()).replaceAll("\\s+", "-");
        if (Names.whyInvalid(base, Names.MAX_SHARE_NAME_BYTES) != null) base = "folder";
        String name = base;
        for (int n = 2; taken(name); n++) name = base + "-" + n;
        return name;
    }

    private boolean taken(String name) {
        for (Folder shared : folders) if (shared.name().equals(name)) return true;
        return false;
    }

    private String uniqueDeviceName(String base) {
        String name = base;
        for (int n = 2; whyNotADeviceName(name, null) != null; n++) {
            String suffix = "-" + n;
            name = (base.length() + suffix.length() > 64 ? base.substring(0, 64 - suffix.length()) : base) + suffix;
        }
        return name;
    }
}
