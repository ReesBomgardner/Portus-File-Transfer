package portus.workbench.model;

import java.io.IOException;
import java.nio.file.FileVisitResult;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.SimpleFileVisitor;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.BasicFileAttributes;
import java.util.List;
import java.util.Locale;
import java.util.prefs.BackingStoreException;
import java.util.prefs.Preferences;

/**
 * Where the workbench keeps its own things: the folder its bundled server serves, and its
 * saved settings. Neither depends on the folder the application was started from, so starting
 * it from Finder (which starts it in {@code /}) finds the same files as {@code make run-workbench}.
 *
 * <p>Two system properties move both somewhere else, for tests and screenshots:
 * {@code portus.workbench.home} (the data folder) and
 * {@code portus.workbench.preferences} (the name of the preferences node).
 */
public final class AppData {
    private AppData() {
    }

    /**
     * The workbench's data folder: on macOS {@code ~/Library/Application Support/Portus},
     * on Windows {@code %LOCALAPPDATA%\Portus}, elsewhere
     * {@code ${XDG_DATA_HOME:-~/.local/share}/portus}. Not created here.
     */
    public static Path home() {
        String override = System.getProperty("portus.workbench.home", "");
        if (!override.isBlank()) return Path.of(override).toAbsolutePath().normalize();
        return home(System.getProperty("os.name", ""), Path.of(System.getProperty("user.home")), System.getenv());
    }

    /**
     * {@link #home()} for a given system, user folder and environment. On Windows the folder is
     * in {@code %LOCALAPPDATA%}, not {@code %APPDATA%}: the latter roams, copied between machines
     * at every sign-in on some setups, and This Computer's files can be large.
     */
    public static Path home(String osName, Path user, java.util.Map<String, String> env) {
        String os = osName.toLowerCase(Locale.ROOT);
        if (os.contains("mac")) return user.resolve("Library").resolve("Application Support").resolve("Portus");
        if (os.contains("win")) {
            String local = env.get("LOCALAPPDATA");
            Path base = local == null || local.isBlank() ? user.resolve("AppData").resolve("Local") : Path.of(local);
            return base.resolve("Portus");
        }
        String xdg = env.get("XDG_DATA_HOME");
        Path base = xdg == null || xdg.isBlank() || !Path.of(xdg).isAbsolute()
                ? user.resolve(".local").resolve("share") : Path.of(xdg);
        return base.resolve("portus");
    }

    private static final String BUNDLED_FOLDER_KEY = "bundledServerFolder";

    /**
     * The folder the bundled server serves: where the user moved it (Move Server Folder…), or
     * {@code server_files} in the data folder.
     */
    public static Path bundledServerFolder() {
        Preferences prefs = preferences();
        String moved = prefs == null ? "" : prefs.get(BUNDLED_FOLDER_KEY, "");
        if (!moved.isBlank()) {
            try {
                Path path = Path.of(moved);
                if (path.isAbsolute()) return path.normalize();
            } catch (java.nio.file.InvalidPathException ignored) {
                // a setting from another system: the default
            }
        }
        return defaultBundledServerFolder();
    }

    /** Where the bundled server's folder is until it is moved. */
    public static Path defaultBundledServerFolder() {
        return home().resolve("server_files");
    }

    /** Remembers where the bundled server's folder now is; null for the default. */
    public static void rememberBundledServerFolder(Path folder) {
        Preferences prefs = preferences();
        if (prefs == null) return;
        try {
            if (folder == null || folder.equals(defaultBundledServerFolder())) prefs.remove(BUNDLED_FOLDER_KEY);
            else prefs.put(BUNDLED_FOLDER_KEY, folder.toAbsolutePath().normalize().toString());
            prefs.flush();
        } catch (BackingStoreException | RuntimeException ignored) {
            // Settings are optional; the move itself was done
        }
    }

    /**
     * Moves everything in the bundled server's folder {@code from} into {@code to}, which must be
     * empty or not exist yet. On the same disk each entry is renamed; across disks everything is
     * copied first and the originals are deleted only once the copy is complete, so a failure
     * leaves {@code from} as it was (and removes the partial copy). Links are copied as links.
     *
     * @return the number of top-level entries moved
     */
    public static int moveFolderContents(Path from, Path to) throws IOException {
        Files.createDirectories(to);
        try (var check = Files.list(to)) {
            if (check.findAny().isPresent()) throw new IOException(to + " is not empty");
        }
        List<Path> entries;
        try (var list = Files.list(from)) {
            entries = list.toList();
        }
        if (Files.getFileStore(from).equals(Files.getFileStore(to))) {
            List<Path> moved = new java.util.ArrayList<>();
            try {
                for (Path entry : entries) {
                    Files.move(entry, to.resolve(entry.getFileName().toString()), StandardCopyOption.ATOMIC_MOVE);
                    moved.add(entry);
                }
            } catch (IOException | RuntimeException failed) {
                for (Path entry : moved) {  // back where they were, so that "nothing was moved" is true
                    try {
                        Files.move(to.resolve(entry.getFileName().toString()), entry, StandardCopyOption.ATOMIC_MOVE);
                    } catch (IOException ignored) {
                        // stays in the new folder; said in the exception's message below
                        failed.addSuppressed(new IOException(entry.getFileName() + " stayed in " + to));
                    }
                }
                throw failed;
            }
            return entries.size();
        }
        try {
            for (Path entry : entries) copyTree(entry, to.resolve(entry.getFileName().toString()));
        } catch (IOException | RuntimeException failed) {
            try {
                deleteTree(to, false);
            } catch (IOException ignored) {
                // what could not be removed of the partial copy stays; the original is untouched
            }
            throw failed;
        }
        for (Path entry : entries) deleteTree(entry, true);
        return entries.size();
    }

    private static void copyTree(Path source, Path target) throws IOException {
        Files.walkFileTree(source, new SimpleFileVisitor<>() {
            @Override
            public FileVisitResult preVisitDirectory(Path dir, BasicFileAttributes attributes) throws IOException {
                if (!portus.protocol.Folders.isPlain(attributes)) {
                    // A Windows junction: copying would copy what it points to. Refused;
                    // nothing of the original has been touched yet.
                    throw new IOException(dir + " is a junction or another kind of link to a folder; move it by hand");
                }
                Files.copy(dir, target.resolve(source.relativize(dir).toString()), StandardCopyOption.COPY_ATTRIBUTES, LinkOption.NOFOLLOW_LINKS);
                return FileVisitResult.CONTINUE;
            }

            @Override
            public FileVisitResult visitFile(Path file, BasicFileAttributes attributes) throws IOException {
                Files.copy(file, target.resolve(source.relativize(file).toString()), StandardCopyOption.COPY_ATTRIBUTES, LinkOption.NOFOLLOW_LINKS);
                return FileVisitResult.CONTINUE;
            }
        });
    }

    /** Deletes a tree without following links; {@code self} false keeps the top folder. */
    private static void deleteTree(Path top, boolean self) throws IOException {
        if (!portus.protocol.Folders.isPlain(top)) {
            if (self || !Files.isDirectory(top, LinkOption.NOFOLLOW_LINKS)) Files.deleteIfExists(top);
            return;
        }
        Files.walkFileTree(top, new SimpleFileVisitor<>() {
            @Override
            public FileVisitResult preVisitDirectory(Path dir, BasicFileAttributes attributes) throws IOException {
                if (!dir.equals(top) && !portus.protocol.Folders.isPlain(attributes)) {
                    Files.delete(dir); // a junction: the link goes, never what it points to
                    return FileVisitResult.SKIP_SUBTREE;
                }
                return FileVisitResult.CONTINUE;
            }

            @Override
            public FileVisitResult visitFile(Path file, BasicFileAttributes attributes) throws IOException {
                Files.delete(file);
                return FileVisitResult.CONTINUE;
            }

            @Override
            public FileVisitResult postVisitDirectory(Path dir, IOException e) throws IOException {
                if (e != null) throw e;
                if (self || !dir.equals(top)) Files.delete(dir);
                return FileVisitResult.CONTINUE;
            }
        });
    }

    /** The workbench's saved settings, or null where the platform keeps none. */
    public static Preferences preferences() {
        try {
            String override = System.getProperty("portus.workbench.preferences");
            return Preferences.userRoot().node(override != null && !override.isBlank() ? override : "portus-workbench");
        } catch (RuntimeException e) {
            return null;
        }
    }
}
