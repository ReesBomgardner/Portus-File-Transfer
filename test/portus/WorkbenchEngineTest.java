package portus;

import portus.TestRun.Failure;
import portus.TestRun.Skipped;
import portus.workbench.model.FileOrder;
import portus.workbench.model.Operation;
import portus.protocol.tls.KnownServers;
import portus.protocol.tls.TlsClient;
import portus.protocol.FrameTap;
import portus.protocol.FrameType;
import portus.protocol.Messages;
import portus.protocol.Client;
import portus.protocol.ErrorCode;
import portus.server.FileServer;
import portus.workbench.model.ProtocolEvent;
import portus.workbench.model.ProtocolEvent.ChunkProgress;
import portus.workbench.model.ProtocolEvent.DirectorySynced;
import portus.workbench.model.ProtocolEvent.FileEntry;
import portus.workbench.model.ProtocolEvent.FolderCounted;
import portus.workbench.model.ProtocolEvent.FrameReceived;
import portus.workbench.model.ProtocolEvent.FrameSent;
import portus.workbench.model.ProtocolEvent.LocalError;
import portus.workbench.model.ProtocolEvent.LocalListed;
import portus.workbench.model.ProtocolEvent.Refused;
import portus.workbench.model.ProtocolEvent.ReplaceNeeded;
import portus.workbench.model.ProtocolEvent.SharesListed;
import portus.workbench.model.ProtocolEvent.QueuedTransfer;
import portus.workbench.model.ProtocolEvent.TransferCancelled;
import portus.workbench.model.ProtocolEvent.TransferCompleted;
import portus.workbench.model.ProtocolEvent.TransfersQueued;
import portus.workbench.protocol.BundledServer;
import portus.workbench.model.DissectedFrame;
import portus.workbench.model.DissectedFrame.FrameSegment;
import portus.workbench.protocol.FrameDissector;
import portus.workbench.protocol.Engine;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.HexFormat;
import java.util.List;
import java.util.Random;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.function.Predicate;

import static portus.TestRun.check;
import static portus.TestRun.expect;

/**
 * The workbench's engine ({@link Engine}), with no window: its events are
 * collected here and its files checked on disk. The same session is run against this project's
 * server over TLS and against {@code tools/reference-server/server.py}, a server written from
 * the specification alone, which also records anything the client does that the specification
 * forbids. The reference server needs {@code python3}; without it that test is skipped.
 */
public final class WorkbenchEngineTest {
    private static final Path SERVER_PY = Path.of("tools", "reference-server", "server.py").toAbsolutePath();

    private Path root, files, library, local, record;
    private FileServer server;
    private Process reference;
    private Engine engine;
    private final BlockingQueue<ProtocolEvent> events = new LinkedBlockingQueue<>();
    private final List<String> serverLog = new CopyOnWriteArrayList<>();

    // ------------------------------------------------------------------ the session, on two servers

    void aWholeSessionAgainstThisServer() throws Exception {
        session(thisServer());
    }

    void aWholeSessionAgainstTheReferenceServer() throws Exception {
        session(referenceServer());
        Thread.sleep(150); // the last connection's judgement is written as it closes
        engine.close();
        Thread.sleep(150);
        List<String> violations = Files.exists(record)
                ? Files.readAllLines(record).stream().filter(l -> l.startsWith("VIOLATION")).toList() : List.of();
        check(violations.isEmpty(), "the reference server saw the engine break the specification: " + violations);
    }

    private void session(Engine.Link link) throws Exception {
        engine.connectTo(link);
        SharesListed shares = await(SharesListed.class, s -> true);
        expect(shares.shares().stream().map(s -> s.name() + (s.writable() ? ":rw" : ":ro")).toList(), List.of("files:rw", "library:ro"));
        expect(shares.selected(), "files");
        expect(await(DirectorySynced.class, d -> true).serverFiles(), List.of());

        // Upload: progress, the result, then a listing that shows the file with its size.
        Files.write(local.resolve("a.bin"), random(200_000, 1));
        engine.upload("a.bin", false);
        ChunkProgress last = await(ChunkProgress.class, p -> !p.telemetry().isActive());
        expect(last.telemetry().bytesTransferred(), 200_000L);
        expect(await(TransferCompleted.class, t -> t.command() == Operation.UPLOAD).totalBytes(), 200_000L);
        List<FileEntry> listed = await(DirectorySynced.class, d -> !d.serverFiles().isEmpty()).serverFiles();
        expect(listed.stream().map(f -> f.name() + ":" + f.sizeBytes() + ":" + f.isHighlighted()).toList(), List.of("a.bin:200000:true"));
        expect(sha(files.resolve("a.bin")), sha(local.resolve("a.bin")));
        idle();

        // The same name again: nothing is replaced until the caller says so.
        String before = sha(files.resolve("a.bin"));
        Files.write(local.resolve("a.bin"), random(150_000, 2));
        engine.upload("a.bin", false);
        ReplaceNeeded ask = await(ReplaceNeeded.class, r -> true);
        expect(ask.command() + " " + ask.filename() + " " + ask.renameFrom(), "UPLOAD a.bin null");
        expect(sha(files.resolve("a.bin")), before);
        idle();
        engine.upload("a.bin", true);
        await(TransferCompleted.class, t -> t.command() == Operation.UPLOAD);
        await(DirectorySynced.class, d -> d.serverFiles().size() == 1 && d.serverFiles().get(0).sizeBytes() == 150_000);
        expect(sha(files.resolve("a.bin")), sha(local.resolve("a.bin")));
        idle();

        // Download: the local file is not replaced unasked either; once it is gone the file comes back whole.
        Files.writeString(local.resolve("a.bin"), "the user's own");
        engine.download("a.bin", false);
        ask = await(ReplaceNeeded.class, r -> true);
        expect(ask.command() + " " + ask.filename(), "DOWNLOAD a.bin");
        expect(Files.readString(local.resolve("a.bin")), "the user's own");
        idle();
        check(engine.deleteLocal("a.bin"), "the local file could not be deleted");
        engine.download("a.bin", false);
        expect(await(TransferCompleted.class, t -> t.command() == Operation.DOWNLOAD).totalBytes(), 150_000L);
        await(DirectorySynced.class, d -> d.clientFiles().stream().anyMatch(f -> f.name().equals("a.bin") && f.isHighlighted()));
        expect(sha(local.resolve("a.bin")), sha(files.resolve("a.bin")));
        check(leftovers(local).isEmpty(), "the download left files behind: " + leftovers(local));
        idle();

        // Rename, and a rename onto an existing file.
        engine.renameRemote("a.bin", "b.bin", false);
        expect(await(TransferCompleted.class, t -> t.command() == Operation.RENAME).filename(), "b.bin");
        await(DirectorySynced.class, d -> names(d.serverFiles()).equals(List.of("b.bin")));
        engine.upload("a.bin", false);
        await(TransferCompleted.class, t -> t.command() == Operation.UPLOAD);
        await(DirectorySynced.class, d -> names(d.serverFiles()).equals(List.of("a.bin", "b.bin")));
        idle();
        engine.renameRemote("a.bin", "b.bin", false);
        ask = await(ReplaceNeeded.class, r -> true);
        expect(ask.command() + " " + ask.filename() + " " + ask.renameFrom(), "RENAME b.bin a.bin");
        engine.renameRemote("a.bin", "b.bin", true);
        await(TransferCompleted.class, t -> t.command() == Operation.RENAME);
        await(DirectorySynced.class, d -> names(d.serverFiles()).equals(List.of("b.bin")));

        // A refusal comes with its code and in words, and the connection goes on.
        engine.deleteRemote("nope");
        Refused refused = await(Refused.class, r -> true);
        expect(refused.command() + " " + refused.error() + " " + refused.connectionClosed(), "DELETE NOT_FOUND false");
        check(refused.explanation().contains("no such file"), "not explained: " + refused.explanation());
        engine.deleteRemote("b.bin");
        await(TransferCompleted.class, t -> t.command() == Operation.DELETE);
        await(DirectorySynced.class, d -> d.serverFiles().isEmpty());
        try (var stored = Files.list(files)) {
            expect(stored.map(p -> p.getFileName().toString()).filter(n -> !n.startsWith(".")).toList(), List.of());
        }

        // Another share: listed on its own, and read-only is said as such.
        Files.writeString(library.resolve("manual.txt"), "read me");
        engine.selectShare("library");
        expect(await(SharesListed.class, s -> true).selected(), "library");
        await(DirectorySynced.class, d -> names(d.serverFiles()).equals(List.of("manual.txt")));
        engine.upload("a.bin", false);
        refused = await(Refused.class, r -> true);
        expect(refused.command() + " " + refused.error(), "UPLOAD READ_ONLY");
        idle();
        engine.deleteRemote("manual.txt");
        expect(await(Refused.class, r -> true).error(), ErrorCode.READ_ONLY);
        expect(Files.readString(library.resolve("manual.txt")), "read me");
    }

    // ------------------------------------------------------------------ what the engine must not do

    /** A name is used as a local file name only if it is one. Names come from servers. */
    void aNameThatIsNotAPlainFileNameIsNeverUsedLocally() throws Exception {
        engine.connectTo(thisServer());
        await(DirectorySynced.class, d -> true);
        Files.writeString(root.resolve("outside.txt"), "outside the local folder");
        for (String name : List.of("../outside.txt", "..", ".", "sub/file", "sub\\file", ".hidden", "", " ")) {
            if (!name.equals("sub/file")) { // a path on the server now, fetched as "file" (below)
                engine.download(name, true);
                LocalError error = await(LocalError.class, e -> e.command() == Operation.DOWNLOAD);
                check(error.diagnosticMessage().contains("can't be used for a local file"), name + ": " + error.diagnosticMessage());
                idle();
            }
            engine.upload(name, true);
            await(LocalError.class, e -> e.command() == Operation.UPLOAD);
            idle();
            check(!engine.deleteLocal(name), "deleted through the name " + name);
            check(!engine.renameLocal(name, "x"), "renamed through the name " + name);
        }
        expect(Files.readString(root.resolve("outside.txt")), "outside the local folder");
        try (var entries = Files.list(root)) {
            expect(entries.map(p -> p.getFileName().toString()).sorted().toList(),
                    List.of("authorized_keys", "files", "library", "local", "outside.txt"));
        }
        check(serverLog.stream().noneMatch(l -> l.contains("DOWNLOAD") || l.contains("UPLOAD")), "a request reached the server: " + serverLog);
    }

    /**
     * A key removed on the server (or a server that stops) shows without a click: the engine
     * asks the server shown whether it is still there every 2 s while nothing else runs, rather
     * than leave it to the next click. The asking is not shown in the inspector, and after the failure is reported it is not repeated, since each
     * attempt with a removed key counts towards a ban.
     */
    void aKeyRemovedOnTheServerIsNoticedWithoutAClick() throws Exception {
        engine.connectTo(thisServer());
        await(DirectorySynced.class, d -> true);
        Thread.sleep(4_500); // two rounds of asking, with nothing else going on
        List<ProtocolEvent> quiet = new ArrayList<>();
        events.drainTo(quiet);
        check(quiet.stream().noneMatch(e -> e instanceof FrameSent || e instanceof FrameReceived),
                "the inspector was shown the engine's own asking: " + quiet);
        check(quiet.stream().noneMatch(e -> e instanceof LocalError), "a failure with the server still there: " + quiet);

        long removed = System.nanoTime();
        Files.writeString(root.resolve("authorized_keys"), "# alice removed\n" + TestKeys.BOB.fingerprint() + " bob\n");
        LocalError said = await(LocalError.class, e -> e.command() == Operation.LIST, true);
        long ms = (System.nanoTime() - removed) / 1_000_000;
        check(said.diagnosticMessage().contains("did not accept this key"), "not said why: " + said.diagnosticMessage());
        check(ms < 5_000, "noticed after " + ms + " ms");

        Thread.sleep(5_000);
        List<ProtocolEvent> after = new ArrayList<>();
        events.drainTo(after);
        check(after.stream().noneMatch(e -> e instanceof LocalError), "it kept trying with a removed key: " + after);
    }

    void anUnreachableServerIsReportedAndTheLocalFolderStillShown() throws Exception {
        Files.writeString(local.resolve("mine.txt"), "x");
        engine.connectTo(new Engine.Link() {
            public Client connect(FrameTap tap) throws IOException {
                throw new java.net.ConnectException("Connection refused");
            }

            public String host() {
                return "box.example";
            }

            public int port() {
                return 3443;
            }

            public boolean local() {
                return false;
            }
        });
        DirectorySynced shown = await(DirectorySynced.class, d -> true, true);
        expect(names(shown.clientFiles()), List.of("mine.txt"));
        expect(shown.serverFiles(), List.of());
        LocalError error = await(LocalError.class, e -> true);
        check(error.diagnosticMessage().contains("box.example:3443"), "the server is not named: " + error.diagnosticMessage());
        engine.upload("mine.txt", false);
        await(LocalError.class, e -> e.command() == Operation.UPLOAD);
        idle();
    }

    /** Both panes list folders first, then names as Finder orders them; a column sorts either way. */
    void filesAreListedFoldersFirstInNaturalOrder() {
        List<FileEntry> files = new java.util.ArrayList<>(List.of(
                entry("Episode 10.mkv", 300, false), entry("episode 2.mkv", 100, false), entry("Zebra", -1, true),
                entry("Episode 1.mkv", 200, false), entry("alpha", -1, true), entry("Épisode 3.mkv", 50, false)));
        files.sort(FileOrder.of(FileOrder.Column.NAME, true));
        expect(names(files), List.of("alpha", "Zebra", "Episode 1.mkv", "episode 2.mkv", "Épisode 3.mkv", "Episode 10.mkv"));
        files.sort(FileOrder.of(FileOrder.Column.NAME, false));
        expect(names(files), List.of("Zebra", "alpha", "Episode 10.mkv", "Épisode 3.mkv", "episode 2.mkv", "Episode 1.mkv"));
        files.sort(FileOrder.of(FileOrder.Column.SIZE, false));
        expect(names(files), List.of("Zebra", "alpha", "Episode 10.mkv", "Episode 1.mkv", "episode 2.mkv", "Épisode 3.mkv"));
        check(FileOrder.compareNames("a", "A") != 0, "two names that differ only in case compare equal");
        check(FileOrder.compareNames("file 007", "file 7") > 0 && FileOrder.compareNames("file 07", "file 8") < 0, "leading zeros");
    }

    private static FileEntry entry(String name, long size, boolean folder) {
        return new FileEntry(name, size, 0, folder ? "FOLDER" : "MKV", null, false, true, folder);
    }

    void withNoServerEveryOperationSaysSo() throws Exception {
        Files.writeString(local.resolve("mine.txt"), "x");
        engine.refresh();
        check(await(LocalError.class, e -> true, true).diagnosticMessage().contains("Not connected"), "not said");
        engine.upload("mine.txt", false);
        check(await(LocalError.class, e -> e.command() == Operation.UPLOAD, true).diagnosticMessage().contains("Not connected"), "not said");
        idle();
        engine.deleteRemote("x");
        check(await(LocalError.class, e -> e.command() == Operation.DELETE, true).diagnosticMessage().contains("Not connected"), "not said");
    }

    /**
     * Transfers asked for while one runs wait their turn and run in order (several files
     * can be dropped at once). Listing is not a transfer: it is answered meanwhile.
     */
    void transfersRunOneAtATimeInTheOrderAskedFor() throws Exception {
        engine.connectTo(thisServer());
        await(DirectorySynced.class, d -> true);
        Files.write(local.resolve("big.bin"), random(8 * 1024 * 1024, 3));
        Files.writeString(local.resolve("small.txt"), "x");
        List<String> order = new CopyOnWriteArrayList<>();
        engine.addListener(e -> {
            if (e instanceof TransferCompleted t && t.command() == Operation.UPLOAD) order.add(t.filename());
            if (e instanceof ChunkProgress p && p.telemetry().isActive() && p.telemetry().filename().equals("big.bin")
                    && Files.exists(files.resolve("small.txt"))) order.add("small.txt stored while big.bin was moving");
        });
        engine.upload("big.bin", false);
        engine.upload("small.txt", false);
        check(engine.isTransferActive(), "nothing is queued");
        engine.refresh();
        await(TransferCompleted.class, t -> t.command() == Operation.LIST);
        idle();
        expect(order, List.of("big.bin", "small.txt"));
        expect(Files.readString(files.resolve("small.txt")), "x");
    }

    /**
     * A download touches only the file it
     * names: a file of the user's that looks like a staging name is left as it was.
     */
    void aDownloadLeavesTheUsersOtherFilesAlone() throws Exception {
        Files.writeString(files.resolve("report.txt"), "from the server");
        Files.writeString(local.resolve("report.txt.part"), "the user's own file");
        Files.writeString(local.resolve(".report.txt.part"), "the user's own hidden file");
        engine.connectTo(thisServer());
        await(DirectorySynced.class, d -> names(d.serverFiles()).equals(List.of("report.txt")));
        engine.download("report.txt", false);
        await(TransferCompleted.class, t -> t.command() == Operation.DOWNLOAD);
        idle();
        expect(Files.readString(local.resolve("report.txt")), "from the server");
        expect(Files.readString(local.resolve("report.txt.part")), "the user's own file");
        expect(Files.readString(local.resolve(".report.txt.part")), "the user's own hidden file");
        try (var all = Files.list(local)) {
            expect(all.map(f -> f.getFileName().toString()).sorted().toList(),
                    List.of(".report.txt.part", "report.txt", "report.txt.part"));
        }
    }

    /**
     * The file manager keeps the same file
     * selected when a listing arrives, moves to the next when it is gone, and selects a file
     * just uploaded.
     */
    void refreshKeepsTheSelectionAndSelectsTheNewFile() throws Exception {
        System.setProperty("java.awt.headless", "true");
        var ui = new portus.workbench.ui.DualFileCommander(n -> {}, n -> {}, n -> {}, () -> {});
        List<FileEntry> abc = entries("a.txt", "b.txt", "c.txt");
        javax.swing.SwingUtilities.invokeAndWait(() -> {
            ui.updateDirectories(local, abc, abc, 2, 1);                // c.txt selected here, b.txt on the server
            ui.refreshDirectories(local, entries("0.txt", "a.txt", "b.txt", "c.txt"), entries("0.txt", "a.txt", "b.txt", "c.txt"));
        });
        expect(ui.getSelectedServerFilename(), "b.txt");                 // same file, not row 0 or row 1
        expect(ui.getSelectedClientFilename(), "c.txt");
        javax.swing.SwingUtilities.invokeAndWait(() ->
                ui.refreshDirectories(local, abc, entries("0.txt", "a.txt", "c.txt"))); // b.txt deleted
        expect(ui.getSelectedServerFilename(), "c.txt");                 // the next file, where it was
        javax.swing.SwingUtilities.invokeAndWait(() -> {
            ui.selectAfterRefresh(true, "new.txt");                      // just uploaded
            ui.refreshDirectories(local, abc, entries("0.txt", "a.txt", "c.txt", "new.txt"));
        });
        expect(ui.getSelectedServerFilename(), "new.txt");
        // Another local folder starts at its first row; no folder shows nothing to select.
        javax.swing.SwingUtilities.invokeAndWait(() -> ui.showLocal(root, entries("x.txt", "y.txt")));
        expect(ui.getSelectedClientFilename(), "x.txt");
        javax.swing.SwingUtilities.invokeAndWait(() -> ui.showLocal(null, abc));
        expect(ui.getSelectedClientFilename(), null);
        expect(ui.localFolder(), null);
    }

    /**
     * Several rows at once: the file manager hands over every row selected (⌘A selects them
     * all), and a long name is shortened in its middle, keeping both ends.
     */
    void severalRowsAreSelectedTogether() throws Exception {
        System.setProperty("java.awt.headless", "true");
        var ui = new portus.workbench.ui.DualFileCommander(n -> {}, n -> {}, n -> {}, () -> {});
        List<FileEntry> abc = entries("a.txt", "b.txt", "c.txt");
        javax.swing.SwingUtilities.invokeAndWait(() -> {
            ui.updateDirectories(local, abc, abc, 0, 1);
            ui.selectAll(true);
        });
        expect(names(ui.selectedServerEntries()), List.of("a.txt", "b.txt", "c.txt"));
        expect(names(ui.selectedClientEntries()), List.of("a.txt"));
        // A listing of the same folder that follows keeps them selected, less any that went.
        javax.swing.SwingUtilities.invokeAndWait(() -> ui.refreshDirectories(local, abc, abc));
        expect(names(ui.selectedServerEntries()), List.of("a.txt", "b.txt", "c.txt"));
        javax.swing.SwingUtilities.invokeAndWait(() -> ui.refreshDirectories(local, abc, entries("a.txt", "c.txt")));
        expect(names(ui.selectedServerEntries()), List.of("a.txt", "c.txt"));
        // Another folder starts with one row.
        javax.swing.SwingUtilities.invokeAndWait(() -> {
            ui.showServerFolder("sub");
            ui.refreshDirectories(local, abc, abc);
        });
        expect(names(ui.selectedServerEntries()), List.of("a.txt"));

        // A path given the room it asks for shows every part, whole; "…" appears only without it.
        var crumbs = new portus.workbench.ui.Breadcrumbs();
        crumbs.setParts(List.of("~", "Movies"), false, i -> {});
        crumbs.setSize(crumbs.getPreferredSize());
        crumbs.doLayout();
        expect(shownParts(crumbs, 2), "~|Movies");
        crumbs.setParts(List.of("files", "Music", "Albums", "2026", "Kind of Blue"), false, i -> {});
        crumbs.setSize(crumbs.getPreferredSize());
        crumbs.doLayout();
        expect(shownParts(crumbs, 5), "files|Music|Albums|2026|Kind of Blue");
        crumbs.setSize(crumbs.getPreferredSize().width - 30, 21);
        crumbs.doLayout();
        check(!crumbs.part(1).isVisible() && crumbs.part(0).isVisible() && crumbs.part(4).isVisible(), "not folded in the middle: " + shownParts(crumbs, 5));

        var fm = new javax.swing.JLabel().getFontMetrics(new java.awt.Font(java.awt.Font.MONOSPACED, java.awt.Font.PLAIN, 12));
        String path = "~/Documents/Projects/Portus/a-very-long-folder-name-indeed";
        expect(portus.workbench.ui.Breadcrumbs.middle(path, fm, 10_000), path);
        String shown = portus.workbench.ui.Breadcrumbs.middle(path, fm, fm.stringWidth("~/Documents/Pro…ame-indeed"));
        check(shown.startsWith("~/Doc") && shown.endsWith("indeed") && shown.contains("…"), shown);
        check(fm.stringWidth(shown) <= fm.stringWidth("~/Documents/Pro…ame-indeed"), "wider than asked: " + shown);
    }

    /**
     * Several server items as one operation: moved into a folder together, their folders
     * counted together, folders downloaded with everything in them (into the open folder or a
     * folder inside it, never outside), then deleted together.
     */
    void severalServerItemsMoveDownloadAndGoTogether() throws Exception {
        Files.writeString(files.resolve("a.txt"), "aa");
        Files.writeString(files.resolve("b.txt"), "bbb");
        Files.createDirectories(files.resolve("F/G"));
        Files.writeString(files.resolve("F/x.txt"), "x");
        Files.writeString(files.resolve("F/G/y.txt"), "yy");
        Files.createDirectories(files.resolve("Dest"));
        engine.connectTo(thisServer());
        await(SharesListed.class, s -> true);
        idle();

        engine.moveRemote(List.of("a.txt", "b.txt"), "Dest");
        TransferCompleted moved = await(TransferCompleted.class, t -> t.command() == Operation.RENAME);
        expect(moved.filename() + " / " + moved.note(), "2 items / Moved to Dest");
        check(Files.exists(files.resolve("Dest/a.txt")) && Files.exists(files.resolve("Dest/b.txt")), "not moved");

        engine.countRemote(List.of("F", "Dest"));
        FolderCounted counted = await(FolderCounted.class, c -> true);
        expect(counted.paths() + " " + counted.files() + " " + counted.folders() + " " + counted.bytes(), "[F, Dest] 4 1 8");

        engine.downloadFolder("F", null);
        TransferCompleted got = await(TransferCompleted.class, t -> t.command() == Operation.DOWNLOAD && t.filename().equals("F"));
        expect(got.note(), "2 files");
        idle();
        expect(Files.readString(local.resolve("F/G/y.txt")), "yy");
        // Again: what is already here is left as it is, and said to be.
        engine.downloadFolder("F", null);
        check(await(TransferCompleted.class, t -> t.command() == Operation.DOWNLOAD).note().startsWith("0 files; 2 left out"), "not skipped");
        idle();

        // Into a folder inside the open one; never into one outside it.
        engine.download("Dest/a.txt", local.resolve("F/G"), false);
        await(TransferCompleted.class, t -> t.command() == Operation.DOWNLOAD && t.filename().equals("a.txt"));
        idle();
        expect(Files.readString(local.resolve("F/G/a.txt")), "aa");
        engine.download("Dest/b.txt", root, false);
        check(await(LocalError.class, e -> true, true).diagnosticMessage().contains("can't be used for a local file"), "written outside the open folder");
        idle();
        check(!Files.exists(root.resolve("b.txt")), "written outside the open folder");

        engine.deleteRemote(List.of("F", "Dest"), java.util.Set.of("F", "Dest"));
        expect(await(TransferCompleted.class, t -> t.command() == Operation.DELETE).filename(), "2 items");
        check(!Files.exists(files.resolve("F")) && !Files.exists(files.resolve("Dest")), "not deleted");
    }

    /**
     * Transfers wait their turn. One waiting can be dropped; the one running stops at its next
     * chunk, keeps what arrived, and continues from there when asked for again. The next one
     * then runs.
     */
    void transfersWaitTheirTurnAndCanBeCancelled() throws Exception {
        byte[] big = random(3_000_000, 7);
        for (String n : List.of("one.bin", "two.bin", "three.bin")) Files.write(files.resolve(n), big);
        engine.connectTo(thisServer());
        await(SharesListed.class, s -> true);
        idle();
        java.util.concurrent.CountDownLatch started = new java.util.concurrent.CountDownLatch(1);
        java.util.concurrent.CountDownLatch release = new java.util.concurrent.CountDownLatch(1);
        // Holds the first transfer at its first chunk until the queue has been looked at.
        engine.addListener(event -> {
            if (event instanceof ChunkProgress p && p.telemetry().filename().equals("one.bin") && started.getCount() > 0) {
                started.countDown();
                try {
                    release.await(20, TimeUnit.SECONDS);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
            }
        });
        engine.download("one.bin", false);
        engine.download("two.bin", false);
        engine.download("three.bin", false);
        check(started.await(20, TimeUnit.SECONDS), "the first transfer did not start");
        List<QueuedTransfer> queue = await(TransfersQueued.class, q -> q.transfers().size() == 3 && q.transfers().get(0).running()).transfers();
        expect(queue.stream().map(t -> t.filename() + (t.running() ? "*" : "")).toList(), List.of("one.bin*", "two.bin", "three.bin"));
        engine.cancelTransfer(queue.get(2).id());
        engine.cancelTransfer(queue.get(0).id());
        expect(await(TransfersQueued.class, q -> q.transfers().size() == 1).transfers().get(0).filename(), "two.bin");
        release.countDown();

        TransferCancelled cancelled = await(TransferCancelled.class, c -> true);
        expect(cancelled.filename(), "one.bin");
        await(TransferCompleted.class, t -> t.command() == Operation.DOWNLOAD && t.filename().equals("two.bin"));
        idle();
        check(!Files.exists(local.resolve("one.bin")) && !Files.exists(local.resolve("three.bin")), "a cancelled transfer finished");
        check(leftovers(local).stream().noneMatch(n -> n.contains("three")), "a transfer cancelled while waiting was started: " + leftovers(local));
        expect(await(TransfersQueued.class, q -> q.transfers().isEmpty()).transfers(), List.of());

        engine.download("one.bin", false);
        TransferCompleted resumed = await(TransferCompleted.class, t -> t.command() == Operation.DOWNLOAD && t.filename().equals("one.bin"));
        check(resumed.note() != null && resumed.note().startsWith("Continued an earlier download"), "started again from the start: " + resumed.note());
        idle();
        expect(sha(local.resolve("one.bin")), sha(files.resolve("one.bin")));
    }

    /**
     * Folders in the local folder: made, renamed, and deleted with everything in them; a link
     * goes as a link, and what it points to stays. (Where there is a Trash, deleting moves there
     * instead; that is not run here, so as not to fill the Trash of the machine running it.)
     */
    void localFoldersAreMadeRenamedAndDeleted() throws Exception {
        check(engine.mkdirLocal("Photos"), "not made");
        check(!engine.mkdirLocal("Photos"), "made twice");
        check(!engine.mkdirLocal("../out"), "made outside the folder");
        Files.writeString(local.resolve("Photos/a.jpg"), "a");
        check(engine.renameLocal("Photos", "Pictures"), "not renamed");
        check(Files.exists(local.resolve("Pictures/a.jpg")), "renamed without its files");
        if (Engine.canUseTrash()) throw new Skipped("this system has a Trash; deleting moves there, which is checked by hand");
        Files.writeString(library.resolve("kept.txt"), "kept");
        boolean link = true;
        try {
            Files.createSymbolicLink(local.resolve("Library"), library);
        } catch (IOException | UnsupportedOperationException e) {
            link = false;
        }
        List<String> names = link ? List.of("Pictures", "Library", "missing") : List.of("Pictures", "missing");
        expect(engine.deleteLocal(names), List.of("missing"));
        check(!Files.exists(local.resolve("Pictures"), java.nio.file.LinkOption.NOFOLLOW_LINKS), "not deleted");
        check(!Files.exists(local.resolve("Library"), java.nio.file.LinkOption.NOFOLLOW_LINKS), "the link was not deleted");
        expect(Files.readString(library.resolve("kept.txt")), "kept");
    }

    /**
     * Server names: kept per address, newest first, one line each; a name can't break out of
     * its line, and is cut to its length. Renaming leaves the order alone; using one puts it
     * first; forgetting removes only it.
     */
    void serversKeepTheNamesGivenThem() {
        var none = List.<portus.workbench.model.SavedServers.Saved>of();
        var one = portus.workbench.model.SavedServers.used(none, "192.168.1.23", 3443, "Living Room PC");
        var two = portus.workbench.model.SavedServers.used(one, "pc.local", 3443, null);
        expect(two.stream().map(portus.workbench.model.SavedServers.Saved::shown).toList(), List.of("pc.local:3443", "Living Room PC"));
        var again = portus.workbench.model.SavedServers.used(two, "192.168.1.23", 3443, null);
        expect(again.get(0).shown(), "Living Room PC");
        var renamed = portus.workbench.model.SavedServers.renamed(again, "PC.LOCAL", 3443, "Gaming PC");
        expect(renamed.get(1).shown(), "Gaming PC");
        expect(portus.workbench.model.SavedServers.parse(portus.workbench.model.SavedServers.format(renamed)), renamed);

        String sneaky = "Den\nevil.example\t1\tFake\u202Eexe";
        var stored = portus.workbench.model.SavedServers.parse(portus.workbench.model.SavedServers.format(
                portus.workbench.model.SavedServers.used(none, "pc.local", 3443, sneaky)));
        expect(stored.size(), 1);
        expect(stored.get(0).name(), "Den evil.example 1 Fake exe");
        expect(portus.workbench.model.SavedServers.cleanName("x".repeat(100)).length(), portus.workbench.model.SavedServers.MAX_NAME);
        expect(portus.workbench.model.SavedServers.forgotten(renamed, "pc.local", 3443).size(), 1);
        expect(portus.workbench.model.SavedServers.parse("junk\nhost\tnot-a-port\tx\n\tx\t\n"), List.of());
    }

    /** The parts a path bar shows, with their text as drawn. */
    private static String shownParts(portus.workbench.ui.Breadcrumbs crumbs, int n) {
        List<String> shown = new java.util.ArrayList<>();
        for (int i = 0; i < n; i++) {
            if (crumbs.part(i).isVisible()) shown.add(((javax.swing.JButton) crumbs.part(i)).getText());
        }
        return String.join("|", shown);
    }

    private static List<FileEntry> entries(String... names) {
        List<FileEntry> list = new ArrayList<>();
        for (String n : names) list.add(new FileEntry(n, 1, 0, "TXT", "ON SERVER", false, true));
        return list;
    }

    /** The inspector's tap reaches the connections the engine opens itself. */
    void theFrameTapSeesTheEnginesConnections() throws Exception {
        List<String> seen = new CopyOnWriteArrayList<>();
        engine.setFrameTap((direction, type, length, payload) -> seen.add((direction == FrameTap.Direction.SENT ? ">" : "<") + type));
        engine.connectTo(thisServer());
        await(TransferCompleted.class, t -> t.command() == Operation.LIST);
        expect(seen.subList(0, 6), List.of(">" + FrameType.HELLO, "<" + FrameType.HELLO_OK, ">" + FrameType.LIST_SHARES,
                "<" + FrameType.SHARES, ">" + FrameType.LIST, "<" + FrameType.LIST_PAGE));
    }

    void switchingServersClosesTheConnectionsToTheOldOne() throws Exception {
        engine.connectTo(thisServer());
        await(TransferCompleted.class, t -> t.command() == Operation.LIST);
        serverLog.clear();
        engine.connectTo(null);
        expect(await(DirectorySynced.class, d -> true).serverFiles(), List.of()); // asked for, so not a failure
        waitFor(() -> serverLog.stream().anyMatch(l -> l.contains("closed")), "the old server to see its connection closed");
    }

    /**
     * A server that fails slowly (a name that takes seconds not to resolve), left for another:
     * its failure, arriving after the switch, is not reported. It would overwrite what the new
     * choice says.
     */
    void aServerLeftBehindDoesNotReportItsLateFailure() throws Exception {
        java.util.concurrent.CountDownLatch asked = new java.util.concurrent.CountDownLatch(1);
        java.util.concurrent.CountDownLatch fail = new java.util.concurrent.CountDownLatch(1);
        engine.connectTo(new Engine.Link() {
            public portus.protocol.Client connect(portus.protocol.FrameTap tap) throws IOException {
                asked.countDown();
                try {
                    fail.await(20, TimeUnit.SECONDS);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
                throw new java.net.UnknownHostException("slow.invalid");
            }

            public String host() {
                return "slow.invalid";
            }

            public int port() {
                return 3443;
            }

            public boolean local() {
                return false;
            }
        });
        check(asked.await(20, TimeUnit.SECONDS), "the slow server was never asked");
        engine.connectTo(null);
        await(DirectorySynced.class, d -> true);
        fail.countDown();
        Thread.sleep(500); // the old listing's failure would arrive about now
        idle();
        for (ProtocolEvent e : List.copyOf(events)) {
            check(!(e instanceof LocalError le && le.diagnosticMessage().contains("slow.invalid")), "a stale failure was reported: " + e);
        }
    }

    // ------------------------------------------------------------------ the bundled server

    void theBundledServerServesTheEngineAndNobodyElse() throws Exception {
        List<String> log = new CopyOnWriteArrayList<>();
        try (BundledServer bundled = new BundledServer(files, log::add); BundledServer second = new BundledServer(library, log::add)) {
            // A port of its own each time: nothing fixed for another program to take first.
            check(bundled.port() != second.port() && bundled.port() != 3001 && second.port() != 3001,
                    "ports " + bundled.port() + " and " + second.port());
            check(!bundled.clientFingerprint().equals(second.clientFingerprint()), "two launches share a key");
            Files.write(local.resolve("a.bin"), random(100_000, 5));
            engine.connectTo(bundled.link());
            SharesListed shares = await(SharesListed.class, s -> true);
            expect(shares.shares().stream().map(s -> s.name() + ":" + s.writable()).toList(), List.of("files:true"));
            expect(await(DirectorySynced.class, d -> true).serverIsLocal(), true);
            engine.upload("a.bin", false);
            await(TransferCompleted.class, t -> t.command() == Operation.UPLOAD);
            await(DirectorySynced.class, d -> names(d.serverFiles()).equals(List.of("a.bin")));
            expect(sha(files.resolve("a.bin")), sha(local.resolve("a.bin")));
            idle();
            // Another user of this machine who finds the port: no key but the workbench's is accepted,
            // not even the key of the other workbench.
            engine.connectTo(new Engine.Link() {
                public Client connect(FrameTap tap) throws IOException {
                    return TlsClient.connect("127.0.0.1", bundled.port(), TestKeys.ALICE,
                            new KnownServers(Files.createTempFile("portus-engine-test", ".known")), (h, p, f) -> true, 8_000, tap);
                }

                public String host() {
                    return "127.0.0.1";
                }

                public int port() {
                    return bundled.port();
                }

                public boolean local() {
                    return false;
                }
            });
            LocalError refused = await(LocalError.class, e -> true, true);
            check(refused.diagnosticMessage().contains("did not accept this key"), refused.diagnosticMessage());
            check(log.stream().noneMatch(l -> l.contains("user alice")), "alice was let in: " + log);
        }
    }

    /**
     * The bundled server's place is taken, after it has gone, by a server with another key that
     * would let the workbench in. The workbench must refuse it before sending anything.
     */
    void nothingElseMayAnswerInTheBundledServersPlace() throws Exception {
        BundledServer bundled = new BundledServer(files, serverLog::add);
        Engine.Link link = bundled.link();
        engine.connectTo(link);
        await(TransferCompleted.class, t -> t.command() == Operation.LIST);
        int port = bundled.port();
        String workbenchKey = bundled.clientFingerprint();
        engine.connectTo(null);
        await(DirectorySynced.class, d -> true);
        bundled.close();

        Files.writeString(library.resolve("bait.txt"), "served by the impostor");
        List<String> impostorLog = new CopyOnWriteArrayList<>();
        FileServer impostor = new FileServer(() -> portus.server.Policy.builder().share("files", library, 0).grant("workbench", "files", true).build(),
                new InetSocketAddress(InetAddress.getLoopbackAddress(), port), FileServer.Limits.defaults(), impostorLog::add,
                TestKeys.IMPOSTOR, portus.server.AuthorizedKeys.fixed(java.util.Map.of(workbenchKey, "workbench")), System::currentTimeMillis, null);
        for (int attempt = 0; ; attempt++) {
            try {
                impostor.start();
                break;
            } catch (java.net.BindException e) { // the address is free a moment after the old listener closes, not at once
                if (attempt == 40) throw e;
                Thread.sleep(50);
            }
        }
        try {
            Files.writeString(local.resolve("secret.txt"), "not for the impostor");
            events.clear();
            engine.connectTo(link);
            DirectorySynced shown = await(DirectorySynced.class, d -> true, true);
            expect(shown.serverFiles(), List.of());
            LocalError error = await(LocalError.class, e -> true, true);
            check(error.diagnosticMessage().contains("HAS CHANGED"), "not reported as a changed key: " + error.diagnosticMessage());
            engine.upload("secret.txt", false);
            await(LocalError.class, e -> e.command() == Operation.UPLOAD, true);
            idle();
            Thread.sleep(200);
            check(impostorLog.stream().noneMatch(l -> l.contains("connected: user") || l.contains("UPLOAD") || l.contains("LIST")),
                    "the impostor was spoken to: " + impostorLog);
            check(!Files.exists(library.resolve("secret.txt")), "the file reached the impostor");
        } finally {
            impostor.close();
        }
    }

    // ------------------------------------------------------------------ what the inspector is fed

    /** One frame of the specification's section 11, as printed there. */
    private record Example(boolean client, byte[] bytes) {
    }

    /** The frames in the code blocks of section 11 of {@code docs/protocol.md}, read from the file. */
    private static List<Example> specificationExamples() throws IOException {
        Path spec = Path.of("docs", "protocol.md");
        if (!Files.exists(spec)) throw new Failure(spec.toAbsolutePath() + " not found: run from the repository root");
        List<String> lines = Files.readAllLines(spec);
        int from = lines.indexOf("## 11. Examples");
        if (from < 0) throw new Failure("section 11 of the specification was not found");
        List<Example> examples = new ArrayList<>();
        boolean code = false, client = false;
        StringBuilder hex = null;
        for (String line : lines.subList(from + 1, lines.size())) {
            if (line.startsWith("## ")) break;
            if (line.startsWith("```")) {
                if (hex != null) examples.add(new Example(client, HexFormat.of().parseHex(hex)));
                hex = null;
                code = !code;
                continue;
            }
            if (!code) continue;
            if (line.startsWith("C ") || line.startsWith("S ")) {
                if (hex != null) examples.add(new Example(client, HexFormat.of().parseHex(hex)));
                client = line.startsWith("C");
                hex = new StringBuilder(line.substring(1).replace(" ", ""));
            } else if (hex != null) hex.append(line.replace(" ", ""));
        }
        return examples;
    }

    private static DissectedFrame dissect(boolean client, byte[] frame) {
        FrameType type = FrameType.lookup(frame[0] & 0xFF);
        int length = ((frame[1] & 0xFF) << 24) | ((frame[2] & 0xFF) << 16) | ((frame[3] & 0xFF) << 8) | (frame[4] & 0xFF);
        // As the client's tap gives it: a DATA frame comes without its content.
        return FrameDissector.dissect(1, client ? FrameTap.Direction.SENT : FrameTap.Direction.RECEIVED, type, length,
                type == FrameType.DATA ? null : Arrays.copyOfRange(frame, 5, frame.length));
    }

    /** The fields lie end to end from the first byte to the last, and each holds the bytes at its place. */
    private static void tiles(DissectedFrame frame, byte[] bytes) {
        expect(HexFormat.of().formatHex(frame.capturedBytes()), HexFormat.of().formatHex(bytes));
        int at = 0;
        for (FrameSegment segment : frame.segments()) {
            expect(segment.label() + " at " + segment.byteOffset(), segment.label() + " at " + at);
            check(segment.byteLength() > 0, segment.label() + " is empty");
            expect(HexFormat.of().formatHex(segment.rawBytes()), HexFormat.of().formatHex(bytes, at, at + segment.byteLength()));
            at += segment.byteLength();
        }
        expect(at, bytes.length);
    }

    private static String field(DissectedFrame frame, String label) {
        return frame.segments().stream().filter(s -> s.label().equals(label)).findFirst()
                .orElseThrow(() -> new Failure("no field " + label + " in " + frame.summary())).decodedValue();
    }

    void theDissectorReadsEveryExampleInTheSpecification() throws Exception {
        List<Example> examples = specificationExamples();
        expect(examples.size(), 26);
        List<String> summaries = new ArrayList<>();
        for (Example example : examples) {
            DissectedFrame frame = dissect(example.client(), example.bytes());
            boolean data = (example.bytes()[0] & 0xFF) == FrameType.DATA.code;
            tiles(frame, data ? Arrays.copyOf(example.bytes(), 5) : example.bytes());
            expect(frame.totalWireBytes(), (long) example.bytes().length);
            check(frame.segments().stream().noneMatch(s -> s.kind() == DissectedFrame.SegmentKind.UNPARSED),
                    "bytes left unread in " + frame.summary());
            expect(frame.direction(), example.client() ? DissectedFrame.Direction.TX : DissectedFrame.Direction.RX);
            summaries.add(frame.summary());
        }
        // What it says they mean, against what the specification's prose says of the same bytes.
        DissectedFrame helloOk = dissect(false, examples.get(1).bytes());
        expect(field(helloOk, "MAX_NAME_BYTES") + " " + field(helloOk, "IDLE_TIMEOUT_S") + " " + field(helloOk, "MAX_FILE_SIZE"), "255 300 1,073,741,824");
        DissectedFrame page = dissect(false, examples.get(3).bytes());
        expect(page.segments().stream().filter(s -> s.kind() == DissectedFrame.SegmentKind.NAME).map(FrameSegment::decodedValue).toList(),
                List.of("\"Shows\"", "\"a.txt\"", "\"résumé.pdf\""));
        expect(page.segments().stream().filter(s -> s.label().equals("KIND")).map(FrameSegment::decodedValue).toList(), List.of("2", "1", "1"));
        expect(page.segments().stream().filter(s -> s.label().equals("SIZE")).map(FrameSegment::decodedValue).toList(), List.of("0", "6", "5,368,709,120"));
        expect(page.segments().stream().filter(s -> s.label().equals("MTIME")).map(FrameSegment::decodedValue).toList(),
                List.of("2025-11-11T00:02:00Z", "2025-11-11T00:00:00Z", "2025-11-11T00:01:00Z"));
        expect(summaries.get(2), "LIST \"files\"/ after \"\"");
        expect(summaries.get(4), "LIST \"files\"/\"Shows\" after \"\"");
        expect(summaries.get(5), "MKDIR \"files\"/\"Shows/Firefly (2002)\"");
        expect(summaries.get(7), "RENAME \"files\"/\"a.txt\" to \"Shows/a.txt\"");
        expect(summaries.get(9), "DELETE \"files\"/\"Shows\"");
        expect(summaries.get(10), "ERROR FOLDER_NOT_EMPTY, connection stays open");
        expect(summaries.get(11), "DELETE \"files\"/\"Shows\", RECURSIVE");
        expect(summaries.get(14), "ERROR INVALID_MOVE, connection stays open");
        check(summaries.get(15).contains("RESUME") && !summaries.get(15).contains("OVERWRITE"), summaries.get(15));
        expect(field(dissect(true, examples.get(18).bytes()), "SHA256"), "5891b5b522d5df086d0ff0b110fbd9d21bb4fc7163af34d08286a2e846f6be03");
        check(summaries.get(20).endsWith("from byte 4"), summaries.get(20));
        check(summaries.get(24).contains("OVERWRITE"), summaries.get(24));
        DissectedFrame error = dissect(false, examples.get(25).bytes());
        check(error.isErrorFrame() && error.summary().equals("ERROR NOT_FOUND, connection stays open"), error.summary());
        // The client's own parser reads the same from the same bytes.
        byte[] listing = examples.get(3).bytes();
        Messages.ListPage parsed = Messages.ListPage.parse(Arrays.copyOfRange(listing, 5, listing.length));
        expect(parsed.files().stream().map(e -> "\"" + e.name() + "\"").toList(),
                page.segments().stream().filter(s -> s.kind() == DissectedFrame.SegmentKind.NAME).map(FrameSegment::decodedValue).toList());
    }

    /**
     * A frame cut short, or of bytes that fit no layout, is still shown, whole and in order:
     * the inspector is for looking at exactly the frames that are wrong.
     */
    void theDissectorShowsAnyBytesWithoutFailing() throws Exception {
        int tried = 0;
        for (Example example : specificationExamples()) {
            byte[] whole = example.bytes();
            for (int cut = 5; cut < whole.length; cut++) {
                byte[] part = Arrays.copyOf(whole, cut);
                FrameType type = FrameType.lookup(part[0] & 0xFF);
                DissectedFrame frame = FrameDissector.dissect(1, FrameTap.Direction.RECEIVED, type, whole.length - 5, Arrays.copyOfRange(part, 5, cut));
                tiles(frame, part);
                tried++;
            }
        }
        Random random = new Random(7);
        for (FrameType type : FrameType.values()) {
            for (int i = 0; i < 400; i++) {
                byte[] payload = new byte[random.nextInt(i % 4 == 0 ? 4_000 : 80)];
                random.nextBytes(payload);
                if (i % 3 == 0 && payload.length > 2) payload[0] = 0; // short names, so that the fields after them are reached
                DissectedFrame frame = FrameDissector.dissect(1, FrameTap.Direction.RECEIVED, type, payload.length, payload);
                byte[] bytes = new byte[5 + payload.length];
                bytes[0] = (byte) type.code;
                bytes[3] = (byte) (payload.length >>> 8);
                bytes[4] = (byte) payload.length;
                System.arraycopy(payload, 0, bytes, 5, payload.length);
                tiles(frame, bytes);
                tried++;
            }
        }
        check(tried > 5_000, "only " + tried + " frames tried");
        // A listing as long as a frame allows is counted past the first entries, not laid out in thousands of fields.
        java.io.ByteArrayOutputStream big = new java.io.ByteArrayOutputStream();
        big.write(new byte[]{0, (byte) (3_000 >>> 8), (byte) 3_000});
        for (int i = 0; i < 3_000; i++) {
            big.write(new byte[]{0, 1, 'a', 1});
            big.write(new byte[16]);
        }
        DissectedFrame page = FrameDissector.dissect(1, FrameTap.Direction.RECEIVED, FrameType.LIST_PAGE, big.size(), big.toByteArray());
        check(page.segments().size() < 250, page.segments().size() + " fields for one listing"); // 40 entries of 5 fields, and the header
        check(page.summary().contains("3,000 entries"), page.summary());
    }

    void theInspectorIsFedEachOperationsFramesAndNoFileContent() throws Exception {
        List<String> tapped = new CopyOnWriteArrayList<>();
        engine.setFrameTap((direction, type, length, payload) -> {
            if (type == FrameType.DATA && payload != null) tapped.add("DATA with content");
        });
        engine.connectTo(thisServer());
        expect(described(framesWithHandshake(6)), List.of("TX HELLO", "RX HELLO_OK", "TX LIST_SHARES", "RX SHARES", "TX LIST", "RX LIST_PAGE"));

        byte[] content = random(200_000, 5);
        Files.write(local.resolve("a.bin"), content);
        engine.upload("a.bin", false);
        List<DissectedFrame> upload = frames(5, false);
        expect(described(upload), List.of("TX UPLOAD", "RX UPLOAD_OK", "TX DATA", "TX END", "RX OK"));
        DissectedFrame data = upload.get(2);
        expect(data.badgeText(), "0x34 DATA × 4");
        expect(data.totalWireBytes(), 200_000L + 4 * 5);
        expect(data.capturedBytes().length, 5);
        byte[] needle = Arrays.copyOf(content, 24);
        for (DissectedFrame frame : upload) {
            check(indexOf(frame.capturedBytes(), needle) < 0, "file content reached the inspector in " + frame.operationName());
        }
        await(DirectorySynced.class, d -> d.serverFiles().size() == 1);
        idle();

        engine.download("missing.bin", false);
        List<DissectedFrame> refused = frames(2, true);
        expect(described(refused), List.of("TX DOWNLOAD", "RX ERROR"));
        check(refused.get(1).isErrorFrame(), "the refusal is not marked as an error");
        expect(await(Refused.class, r -> true).error(), ErrorCode.NOT_FOUND);
        idle();

        Files.delete(local.resolve("a.bin"));
        engine.download("a.bin", false);
        List<DissectedFrame> download = frames(4, false);
        expect(described(download), List.of("TX DOWNLOAD", "RX DOWNLOAD_OK", "RX DATA", "RX END"));
        expect(download.get(2).totalWireBytes(), 200_000L + 4 * 5);
        await(DirectorySynced.class, d -> true); // the listing that follows it
        idle();

        engine.renameRemote("a.bin", "b.bin", false);
        expect(described(frames(2, false)), List.of("TX RENAME", "RX OK"));
        await(DirectorySynced.class, d -> names(d.serverFiles()).equals(List.of("b.bin")));
        engine.deleteRemote("b.bin");
        expect(described(frames(2, false)), List.of("TX DELETE", "RX OK"));
        check(tapped.isEmpty(), "the client handed out file content: " + tapped);
    }

    /**
     * The next {@code count} frames of one operation, in order. An operation may run on a new
     * connection (the one it would reuse can be busy with the background check), and then its
     * frames start with that connection's HELLO and HELLO_OK, which are left out here.
     */
    private List<DissectedFrame> frames(int count, boolean failuresExpected) throws InterruptedException {
        DissectedFrame first = nextFrame(failuresExpected);
        if (first.direction() == DissectedFrame.Direction.TX && first.operationName().equals("HELLO")) {
            DissectedFrame answer = nextFrame(failuresExpected);
            expect(answer.operationName(), "HELLO_OK");
            first = nextFrame(failuresExpected);
        }
        List<DissectedFrame> frames = new ArrayList<>(List.of(first));
        while (frames.size() < count) frames.add(nextFrame(failuresExpected));
        return frames;
    }

    /** The next {@code count} frames the inspector is given, in order, a handshake included. */
    private List<DissectedFrame> framesWithHandshake(int count) throws InterruptedException {
        List<DissectedFrame> frames = new ArrayList<>();
        while (frames.size() < count) frames.add(nextFrame(false));
        return frames;
    }

    private DissectedFrame nextFrame(boolean failuresExpected) throws InterruptedException {
        ProtocolEvent event = await(ProtocolEvent.class, e -> e instanceof FrameSent || e instanceof FrameReceived, failuresExpected);
        return event instanceof FrameSent sent ? sent.frame() : ((FrameReceived) event).frame();
    }

    private static List<String> described(List<DissectedFrame> frames) {
        return frames.stream().map(f -> f.direction() + " " + f.operationName()).toList();
    }

    private static int indexOf(byte[] in, byte[] needle) {
        outer:
        for (int i = 0; i + needle.length <= in.length; i++) {
            for (int j = 0; j < needle.length; j++) if (in[i + j] != needle[j]) continue outer;
            return i;
        }
        return -1;
    }


    // ------------------------------------------------------------------ the local folder

    /** The folder chosen is the only one read or written; with none chosen, nothing local is touched. */
    void theChosenLocalFolderIsTheOnlyOneUsed() throws Exception {
        Path other = Files.createDirectory(root.resolve("other"));
        Files.writeString(other.resolve("o.txt"), "in the other folder");
        Files.writeString(files.resolve("s.txt"), "on the server");
        engine.setLocalFolder(null); // as on the first run
        expect(await(LocalListed.class, l -> true).folder(), null);
        engine.connectTo(thisServer());
        expect(await(DirectorySynced.class, d -> names(d.serverFiles()).equals(List.of("s.txt"))).clientFolder(), null);

        // None open: a download is refused with nothing written anywhere, and nothing local is listed.
        engine.download("s.txt", false);
        check(await(LocalError.class, e -> e.command() == Operation.DOWNLOAD, true).diagnosticMessage().contains("No local folder"),
                "not refused for want of a folder");
        idle();
        expect(engine.localEntries(null), List.of());

        // Choose one: listed with its subfolder first, written to on download, and the other left alone.
        Files.createDirectory(local.resolve("sub"));
        Files.writeString(local.resolve("l.txt"), "local");
        engine.setLocalFolder(local);
        LocalListed listed = await(LocalListed.class, l -> true);
        expect(listed.folder(), local.toAbsolutePath().normalize());
        expect(listed.entries().stream().map(e -> e.name() + (e.isFolder() ? "/" : "")).toList(), List.of("sub/", "l.txt"));
        engine.download("s.txt", false);
        await(TransferCompleted.class, t -> t.command() == Operation.DOWNLOAD);
        idle();
        expect(Files.readString(local.resolve("s.txt")), "on the server");
        try (var inOther = Files.list(other)) {
            expect(inOther.map(p -> p.getFileName().toString()).toList(), List.of("o.txt"));
        }
        check(!Files.exists(Path.of("s.txt")), "a file was written to the working directory");

        // A subfolder: the next download goes there.
        engine.setLocalFolder(local.resolve("sub"));
        await(LocalListed.class, l -> l.folder() != null && l.folder().endsWith("sub"));
        engine.download("s.txt", false);
        await(TransferCompleted.class, t -> t.command() == Operation.DOWNLOAD);
        idle();
        check(Files.exists(local.resolve("sub").resolve("s.txt")), "the download did not go to the folder now open");
    }

    /** A folder removed while it is open is shown as none, and a transfer into it is refused, not thrown. */
    void aLocalFolderRemovedWhileOpenIsShownAsNone() throws Exception {
        Path gone = Files.createDirectory(root.resolve("going"));
        engine.setLocalFolder(gone);
        expect(await(LocalListed.class, l -> true).folder(), gone.toAbsolutePath().normalize());
        Files.delete(gone);
        engine.refreshLocal();
        LocalListed after = await(LocalListed.class, l -> true);
        expect(after.chosenFolder(), gone.toAbsolutePath().normalize());
        expect(after.folder(), null);
        expect(after.entries(), List.of());
        expect(engine.localFolder(), gone.toAbsolutePath().normalize()); // still the choice, so it can be named
        engine.connectTo(thisServer());
        await(SharesListed.class, s -> true);
        engine.download("anything", false);
        check(await(LocalError.class, e -> e.command() == Operation.DOWNLOAD, true).diagnosticMessage().contains("no longer there"),
                "not refused because the folder is gone");
    }

    /**
     * Every view of the local folder names the folder chosen when it was read, and agrees with it.
     * A listing read before another folder is chosen is then never taken for the new folder
     * having gone, which the window said for any folder chosen while a listing was under way.
     */
    void eachLocalViewNamesTheFolderItRead() throws Exception {
        Path other = Files.createDirectory(root.resolve("other"));
        Files.writeString(other.resolve("o.txt"), "o");
        engine.connectTo(thisServer());
        await(SharesListed.class, s -> true);
        await(DirectorySynced.class, d -> true);
        events.clear();
        for (int i = 0; i < 20; i++) {
            engine.refresh();
            engine.setLocalFolder(i % 2 == 0 ? other : local);
        }
        Path last = local.toAbsolutePath().normalize();
        int synced = 0, listed = 0;
        boolean lastShown = false;
        long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(20);
        while (synced < 20 || listed < 20) {
            check(System.nanoTime() < deadline, "only " + synced + " listings and " + listed + " local views arrived");
            ProtocolEvent event = events.poll(100, TimeUnit.MILLISECONDS);
            Path chosen, shown;
            List<FileEntry> entries;
            if (event instanceof DirectorySynced d) {
                synced++;
                chosen = d.chosenFolder(); shown = d.clientFolder(); entries = d.clientFiles();
            } else if (event instanceof LocalListed l) {
                listed++;
                chosen = l.chosenFolder(); shown = l.folder(); entries = l.entries();
                lastShown |= last.equals(chosen);
            } else {
                continue;
            }
            expect(shown, chosen); // both folders exist, so the one read is the one shown
            expect(names(entries).contains("o.txt"), other.toAbsolutePath().normalize().equals(chosen));
        }
        check(lastShown, "the folder chosen last was never listed");
    }

    /**
     * Any file can be uploaded, from outside the open folder too, under its name in NFC. A name
     * the server would refuse, and a folder, are stopped here with a reason and nothing sent.
     */
    void filesFromAnywhereAreUploadedInNfcAndBadOnesAreStoppedHere() throws Exception {
        Path elsewhere = Files.createDirectory(root.resolve("elsewhere"));
        String nfd = java.text.Normalizer.normalize("café.txt", java.text.Normalizer.Form.NFD);
        Path decomposed = Files.writeString(elsewhere.resolve(nfd), "accent");
        Path second = Files.writeString(elsewhere.resolve("second.txt"), "two");
        Path hidden = Files.writeString(elsewhere.resolve(".hidden"), "dot");
        engine.connectTo(thisServer());
        await(SharesListed.class, s -> true);
        idle();

        engine.uploadFiles(List.of(decomposed, second)); // queued, not refused as a second transfer
        await(TransferCompleted.class, t -> t.command() == Operation.UPLOAD && t.filename().equals("café.txt"));
        await(TransferCompleted.class, t -> t.command() == Operation.UPLOAD && t.filename().equals("second.txt"));
        idle();
        String nfc = java.text.Normalizer.normalize("café.txt", java.text.Normalizer.Form.NFC);
        check(!nfc.equals(nfd), "the test's two spellings are the same");
        expect(Files.readString(files.resolve(nfc)), "accent");

        int before = serverLog.size();
        engine.uploadFile(hidden, false);
        check(await(LocalError.class, e -> true, true).diagnosticMessage().contains("can't start with"), "a dot-name was not stopped");
        idle();
        check(serverLog.subList(before, serverLog.size()).stream().noneMatch(l -> l.contains("UPLOAD")),
                "something was sent for a refused upload: " + serverLog.subList(before, serverLog.size()));

        // Asked to replace, the question names the file to send, so it is the one sent.
        Files.writeString(second, "two, again");
        engine.uploadFile(second, false);
        ReplaceNeeded ask = await(ReplaceNeeded.class, r -> true);
        expect(ask.source(), second);
        idle();
        engine.uploadFile(ask.source(), true);
        await(TransferCompleted.class, t -> t.command() == Operation.UPLOAD);
        idle();
        expect(Files.readString(files.resolve("second.txt")), "two, again");
    }

    /**
     * Folders on the server: made, opened, filled from a local folder with everything in it,
     * moved, counted and deleted whole. Each listing says which folder it is of.
     */
    void foldersOnTheServerAreBrowsedFilledMovedAndDeleted() throws Exception {
        Path album = Files.createDirectories(root.resolve("elsewhere").resolve("Album"));
        Files.write(album.resolve("01.flac"), random(70_000, 3));
        Files.createDirectories(album.resolve("Scans"));
        Files.writeString(album.resolve("Scans").resolve("cover.jpg"), "cover");
        Files.writeString(album.resolve(".DS_Store"), "left out");
        engine.connectTo(thisServer());
        await(SharesListed.class, s -> true);
        idle();

        engine.mkdirRemote("Music");
        await(TransferCompleted.class, t -> t.command() == Operation.MKDIR && t.filename().equals("Music"));
        DirectorySynced top = await(DirectorySynced.class, d -> names(d.serverFiles()).contains("Music"));
        check(top.serverFiles().stream().anyMatch(e -> e.name().equals("Music") && e.isFolder()), "not shown as a folder");
        expect(top.serverFolder(), "");

        engine.openServerFolder("Music");
        expect(await(DirectorySynced.class, d -> d.serverFolder().equals("Music")).serverFiles(), List.of());
        engine.uploadFiles(List.of(album));   // a folder: made, and filled
        TransferCompleted sent = await(TransferCompleted.class, t -> t.command() == Operation.UPLOAD && t.filename().equals("Album"));
        check(sent.note().startsWith("2 files"), sent.note());
        idle();
        check(java.util.Arrays.equals(Files.readAllBytes(files.resolve("Music/Album/01.flac")), Files.readAllBytes(album.resolve("01.flac"))), "content differs");
        expect(Files.readString(files.resolve("Music/Album/Scans/cover.jpg")), "cover");
        check(!Files.exists(files.resolve("Music/Album/.DS_Store")), "a hidden file was uploaded");

        // Downloads take the file's own name.
        engine.download("Music/Album/01.flac", false);
        await(TransferCompleted.class, t -> t.command() == Operation.DOWNLOAD && t.filename().equals("01.flac"));
        idle();
        check(java.util.Arrays.equals(Files.readAllBytes(local.resolve("01.flac")), Files.readAllBytes(album.resolve("01.flac"))), "content differs");

        // A move, and a move into itself refused.
        engine.renameRemote("Music/Album/Scans/cover.jpg", "Music/cover.jpg", false);
        check(await(TransferCompleted.class, t -> t.command() == Operation.RENAME).note().startsWith("Moved to"), "not said to be a move");
        check(Files.exists(files.resolve("Music/cover.jpg")), "not moved");
        engine.renameRemote("Music", "Music/Album/Music", false);
        expect(await(Refused.class, r -> true, true).error(), ErrorCode.INVALID_MOVE);

        // Counted before it goes, then deleted whole.
        engine.countRemote("Music");
        FolderCounted counted = await(FolderCounted.class, c -> true);
        expect(counted.files() + " " + counted.folders() + " " + counted.bytes(), "2 2 " + (70_000 + "cover".length()));
        engine.deleteRemote("Music", false);
        expect(await(Refused.class, r -> true, true).error(), ErrorCode.FOLDER_NOT_EMPTY);
        engine.deleteRemote("Music", true);
        await(TransferCompleted.class, t -> t.command() == Operation.DELETE);
        // The folder shown is gone: the listing falls back to the share's own folder.
        expect(await(DirectorySynced.class, d -> d.serverFolder().isEmpty()).serverFolder(), "");
        check(!Files.exists(files.resolve("Music")), "not deleted");
    }

    /**
     * Move Server Folder…: everything in the bundled server's folder goes, links as links,
     * into an empty folder, on one disk by renaming and across disks by copying first. A folder
     * that isn't empty is refused with nothing moved.
     */
    void theBundledServersFolderMovesWithEverythingInIt() throws Exception {
        List<Path> targets = new ArrayList<>(List.of(root.resolve("moved-here")));
        Path shm = Path.of("/dev/shm");
        if (Files.isDirectory(shm) && Files.isWritable(shm) && !Files.getFileStore(shm).equals(Files.getFileStore(root))) {
            targets.add(Files.createTempDirectory(shm, "portus-move").resolve("there")); // another disk: the copying path
        }
        for (Path to : targets) {
            Path from = Files.createDirectories(root.resolve("server_files"));
            Files.write(from.resolve("movie.mkv"), random(100_000, 4));
            Files.createDirectories(from.resolve("Shows/Firefly"));
            Files.writeString(from.resolve("Shows/Firefly/e01.mkv"), "episode");
            Files.createDirectories(from.resolve(".portus-staging"));
            boolean link = true;
            try {
                Files.createSymbolicLink(from.resolve("Shows/out"), root.resolve("library"));
            } catch (IOException | UnsupportedOperationException e) {
                link = false;
            }
            String before = sha(from.resolve("movie.mkv"));

            Path busy = Files.createDirectories(root.resolve("busy"));
            Files.writeString(busy.resolve("x"), "x");
            try {
                portus.workbench.model.AppData.moveFolderContents(from, busy);
                throw new Failure("a folder with files in it was taken");
            } catch (IOException expected) {
                check(Files.exists(from.resolve("movie.mkv")), "something moved");
            }

            expect(portus.workbench.model.AppData.moveFolderContents(from, to), 3);
            try (var left = Files.list(from)) {
                expect(left.toList(), List.of());
            }
            expect(sha(to.resolve("movie.mkv")), before);
            expect(Files.readString(to.resolve("Shows/Firefly/e01.mkv")), "episode");
            check(Files.isDirectory(to.resolve(".portus-staging")), "the staging folder was left behind");
            if (link) {
                check(Files.isSymbolicLink(to.resolve("Shows/out")), "a link was followed instead of moved");
                check(Files.exists(root.resolve("library")), "what a link pointed to was moved or deleted");
            }
            for (Path cleanup : to.startsWith(shm) ? List.of(busy, from, to.getParent()) : List.of(busy, from)) {
                try (var walk = Files.walk(cleanup)) {
                    for (Path p : walk.sorted(java.util.Comparator.reverseOrder()).toList()) Files.deleteIfExists(p);
                }
            }
        }
    }

    /**
     * On Windows a name such as "a:b" would write a hidden stream of another file, and "NUL" the
     * device. The workbench there never turns such a name from a server into a local file: the
     * download is refused before anything is asked for. (Forced on with
     * {@code portus.windowsNames}; this server is not under Windows' rules, so it lists them.)
     */
    void onWindowsANameWindowsCanNotHoldIsNeverDownloaded() throws Exception {
        if (System.getProperty("os.name", "").startsWith("Windows")) {
            throw new Skipped("Windows can't hold \"a:b\" as a file, so the server can't offer it here; the Linux and macOS runs check the client");
        }
        Files.writeString(files.resolve("a:b"), "a stream of another file, on Windows");
        engine.connectTo(thisServer());
        await(DirectorySynced.class, d -> names(d.serverFiles()).contains("a:b"));
        String before = System.getProperty("portus.windowsNames");
        System.setProperty("portus.windowsNames", "true");
        try {
            engine.download("a:b", false);
            check(await(LocalError.class, e -> e.command() == Operation.DOWNLOAD, true).diagnosticMessage().contains("can't be used for a local file"),
                    "not refused as a local name");
            idle();
        } finally {
            if (before == null) System.clearProperty("portus.windowsNames");
            else System.setProperty("portus.windowsNames", before);
        }
        try (var written = Files.list(local)) {
            expect(written.map(p -> p.getFileName().toString()).toList(), List.of());
        }
    }

    // ------------------------------------------------------------------ the two servers

    private Engine.Link thisServer() throws IOException {
        KnownServers known = new KnownServers(Files.createTempFile("portus-engine-test", ".known"));
        int port = server.port();
        return new Engine.Link() {
            public Client connect(FrameTap tap) throws IOException {
                return TlsClient.connect("127.0.0.1", port, TestKeys.ALICE, known, (h, p, f) -> true, 8_000, tap);
            }

            public String host() {
                return "127.0.0.1";
            }

            public int port() {
                return port;
            }

            public boolean local() {
                return false;
            }
        };
    }

    private Engine.Link referenceServer() throws Exception {
        if (!Files.exists(SERVER_PY)) throw new Failure(SERVER_PY + " not found: run from the repository root");
        try {
            if (new ProcessBuilder(TestKeys.python(), "--version").redirectErrorStream(true).start().waitFor() != 0) throw new IOException("python3 failed");
        } catch (IOException e) {
            throw new Skipped("python3 was not found, so the engine was NOT checked against the reference server");
        }
        reference = new ProcessBuilder(TestKeys.python(), SERVER_PY.toString(), "--port", "0", "--share", "files=" + files,
                "--share", "library=" + library + ":ro", "--record", record.toString(), "--plain", "--user", "alice").start();
        BufferedReader out = new BufferedReader(new InputStreamReader(reference.getInputStream(), StandardCharsets.UTF_8));
        String first = out.readLine();
        if (first == null || !first.startsWith("LISTENING ")) {
            throw new Failure("the reference server did not start: " + first + " "
                    + new String(reference.getErrorStream().readAllBytes(), StandardCharsets.UTF_8));
        }
        int port = Integer.parseInt(first.substring("LISTENING ".length()).strip());
        Thread.ofVirtual().start(() -> drain(out));
        Thread.ofVirtual().start(() -> drain(new BufferedReader(new InputStreamReader(reference.getErrorStream(), StandardCharsets.UTF_8))));
        return new Engine.Link() {
            public Client connect(FrameTap tap) throws IOException {
                Socket socket = new Socket(InetAddress.getLoopbackAddress(), port);
                socket.setSoTimeout(15_000);
                socket.setTcpNoDelay(true);
                return new Client(socket.getInputStream(), socket.getOutputStream(), socket, tap);
            }

            public String host() {
                return "127.0.0.1";
            }

            public int port() {
                return port;
            }

            public boolean local() {
                return false;
            }
        };
    }

    private void drain(BufferedReader from) {
        try {
            for (String line; (line = from.readLine()) != null; ) serverLog.add(line);
        } catch (IOException stopped) {
            // the server was stopped at the end of the test
        }
    }

    // ------------------------------------------------------------------ helpers

    private <T extends ProtocolEvent> T await(Class<T> type, Predicate<T> wanted) throws InterruptedException {
        return await(type, wanted, false);
    }

    /**
     * The next event of {@code type} that {@code wanted} accepts. A failure nobody asked for
     * ends the wait, unless {@code failuresExpected}: an event that is waited for is never one.
     */
    private <T extends ProtocolEvent> T await(Class<T> type, Predicate<T> wanted, boolean failuresExpected) throws InterruptedException {
        long deadline = System.nanoTime() + 20_000_000_000L;
        List<String> passed = new ArrayList<>();
        while (System.nanoTime() < deadline) {
            ProtocolEvent event = events.poll(100, TimeUnit.MILLISECONDS);
            if (event == null) continue;
            if (type.isInstance(event) && wanted.test(type.cast(event))) return type.cast(event);
            boolean failure = event instanceof LocalError || event instanceof Refused || event instanceof ReplaceNeeded;
            if (failure && !failuresExpected && !type.isInstance(event)) throw new Failure("while waiting for " + type.getSimpleName() + ": " + event);
            passed.add(failure ? event.toString() : event.getClass().getSimpleName()); // a failure says why
        }
        throw new Failure("no " + type.getSimpleName() + " within 20 s; saw " + passed);
    }

    /** Waits for the transfer in progress to be over, so that the next is not turned away as a second one. */
    private void idle() throws Exception {
        waitFor(() -> !engine.isTransferActive(), "the transfer to end");
    }

    private static List<String> names(List<FileEntry> entries) {
        return entries.stream().map(FileEntry::name).toList();
    }

    /** Hidden files in a folder: where an unfinished download would be. */
    private static List<String> leftovers(Path folder) throws IOException {
        try (var entries = Files.list(folder)) {
            return entries.map(p -> p.getFileName().toString()).filter(n -> n.startsWith(".")).toList();
        }
    }

    private static byte[] random(int size, long seed) {
        byte[] bytes = new byte[size];
        new Random(seed).nextBytes(bytes);
        return bytes;
    }

    private static String sha(Path file) throws Exception {
        return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(Files.readAllBytes(file)));
    }

    private interface Condition {
        boolean holds() throws Exception;
    }

    private static void waitFor(Condition condition, String what) throws Exception {
        long end = System.nanoTime() + 20_000_000_000L;
        while (System.nanoTime() < end) {
            if (condition.holds()) return;
            Thread.sleep(10);
        }
        throw new Failure("timed out waiting for " + what);
    }

    private void setUp() throws IOException {
        root = Files.createTempDirectory("portus-engine-test");
        files = Files.createDirectory(root.resolve("files"));
        library = Files.createDirectory(root.resolve("library"));
        local = Files.createDirectory(root.resolve("local"));
        record = root.resolveSibling(root.getFileName() + "-record.txt");
        server = TestKeys.serveToAll(List.of(
                new FileServer.Share("files", files, true, 0),
                new FileServer.Share("library", library, false, 0)),
                new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), FileServer.Limits.defaults(), serverLog::add,
                TestKeys.SERVER, TestKeys.authorizeAliceAndBob(root.resolve("authorized_keys")), System::currentTimeMillis);
        server.start();
        engine = new Engine(local, Runnable::run);
        engine.addListener(events::add);
    }

    private void tearDown() throws IOException {
        engine.close();
        server.close();
        if (reference != null) TestKeys.stopProcessTree(reference);
        // Windows keeps the record file locked until the server has really gone.
        for (int attempt = 1; ; attempt++) {
            try {
                Files.deleteIfExists(record);
                break;
            } catch (java.nio.file.FileSystemException busy) {
                if (attempt == 50) throw busy;
                try {
                    Thread.sleep(100);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    throw busy;
                }
            }
        }
        try (var paths = Files.walk(root)) {
            paths.sorted(Comparator.reverseOrder()).forEach(p -> p.toFile().delete());
        }
    }

    public static void main(String[] args) throws Exception {
        TestRun.run(WorkbenchEngineTest.class, args);
    }
}
