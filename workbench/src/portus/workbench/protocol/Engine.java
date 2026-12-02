package portus.workbench.protocol;

import portus.workbench.model.DissectedFrame;
import portus.workbench.model.Operation;
import portus.protocol.Failures;
import portus.protocol.Folders;
import portus.protocol.ClientPool;
import portus.protocol.FrameTap;
import portus.protocol.FrameType;
import portus.protocol.Frames;
import portus.protocol.Messages;
import portus.protocol.Names;
import portus.protocol.Progress;
import portus.protocol.Refusals;
import portus.protocol.RequestFailedException;
import portus.protocol.Client;
import portus.protocol.ErrorCode;
import portus.workbench.model.ProtocolEvent;
import portus.workbench.model.ProtocolEvent.ChunkProgress;
import portus.workbench.model.ProtocolEvent.Connected;
import portus.workbench.model.ProtocolEvent.DirectorySynced;
import portus.workbench.model.ProtocolEvent.FileEntry;
import portus.workbench.model.ProtocolEvent.FolderCounted;
import portus.workbench.model.ProtocolEvent.QueuedTransfer;
import portus.workbench.model.ProtocolEvent.TransferCancelled;
import portus.workbench.model.ProtocolEvent.TransfersQueued;
import portus.workbench.model.ProtocolEvent.FrameReceived;
import portus.workbench.model.ProtocolEvent.FrameSent;
import portus.workbench.model.ProtocolEvent.LocalError;
import portus.workbench.model.ProtocolEvent.LocalListed;
import portus.workbench.model.ProtocolEvent.Refused;
import portus.workbench.model.ProtocolEvent.ReplaceNeeded;
import portus.workbench.model.ProtocolEvent.ShareInfo;
import portus.workbench.model.ProtocolEvent.SharesListed;
import portus.workbench.model.ProtocolEvent.TransferCompleted;
import portus.workbench.model.ProtocolEvent.TransferTelemetry;

import java.io.IOException;
import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.text.Normalizer;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.Executor;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Consumer;

/**
 * The workbench's client: shares, listings, transfers, renames and deletes on a
 * server reached through a {@link Link}, reported as {@link ProtocolEvent}s.
 *
 * <p>It has no window in it. Events are handed to the {@link Executor} it was given: the
 * application passes the Swing thread, a test passes its own. It does not start a server and
 * does not know how a connection is made or whose key is used; the {@link Link} does (the
 * bundled server's, or one the user named).
 *
 * <p>It never replaces a file without being told to. An upload, a download or a rename that
 * would replace one stops with {@link ReplaceNeeded}, and the caller repeats it with
 * {@code replace} once the user has agreed. An interrupted transfer is resumed without asking.
 */
public final class Engine implements AutoCloseable {

    /** How one server is reached. Each call opens one more connection to it. */
    public interface Link {
        Client connect(FrameTap tap) throws IOException;

        String host();

        int port();

        /** True for the server this application started itself. */
        boolean local();

        /** One line on how the connection is protected, for the server panel; null if there is nothing to say. */
        default String security() {
            return null;
        }
    }

    /** One transfer and a listing or two beside it (specification 6.2: several connections per client). */
    private static final int CONNECTIONS = 3;
    private static final long PROGRESS_EVERY_NANOS = 33_000_000L;
    /**
     * How often a server on another machine is asked whether it is still there, while it is
     * shown and nothing is being transferred: a PING on a connection already open. Without it,
     * a key removed on the server or a server that stopped was noticed only at the next click.
     */
    private static final long WATCH_MILLIS = 2_000;

    /** The local folder shown and transferred to and from; null when none is open. */
    private volatile Path clientDirectory;
    private final Executor deliver;
    private final ExecutorService tasks = Executors.newVirtualThreadPerTaskExecutor();
    /** Uploads and downloads, one at a time, in the order asked for. */
    private final ExecutorService transfers = Executors.newSingleThreadExecutor(Thread.ofVirtual().name("transfer").factory());
    private final List<Consumer<ProtocolEvent>> listeners = new CopyOnWriteArrayList<>();
    private final AtomicInteger transfersWaiting = new AtomicInteger();
    private volatile FrameTap tap = FrameTap.NONE;
    /** Asks the server shown whether it is still there; see {@link #WATCH_MILLIS}. */
    private final java.util.concurrent.ScheduledExecutorService watch =
            Executors.newSingleThreadScheduledExecutor(Thread.ofVirtual().name("watch").factory());
    /** The session whose last listing worked, on another machine; null when there is nothing to watch. */
    private volatile Session watched;
    /** True on the watch's thread: its PINGs are not something the user did, so the inspector doesn't show them. */
    private final ThreadLocal<Boolean> watching = ThreadLocal.withInitial(() -> false);

    /** The server in use, its connections, and the share being shown. Replaced together, under {@code this}. */
    private Link link;
    private ClientPool pool;
    private String share;
    /** The folder of the share being shown: "" for the share's own folder. */
    private String folder = "";

    /**
     * @param clientDirectory the local folder the workbench shows and transfers to and from,
     *                        or null for none yet
     * @param deliver         runs each event's delivery; must run them one at a time, in order
     */
    public Engine(Path clientDirectory, Executor deliver) {
        this.clientDirectory = clientDirectory == null ? null : clientDirectory.toAbsolutePath().normalize();
        this.deliver = deliver;
        watch.scheduleWithFixedDelay(this::stillThere, WATCH_MILLIS, WATCH_MILLIS, java.util.concurrent.TimeUnit.MILLISECONDS);
    }

    /**
     * One PING to the server shown. If it fails, the server is listed once more, which says why
     * (the key was removed, nothing is listening) exactly as a Refresh would. It is not retried
     * after that until a listing works again: each retry with a removed key is a failed handshake,
     * and enough of those get this address banned for a while.
     */
    private void stillThere() {
        Session session = watched;
        if (session == null || session.pool() == null || isTransferActive() || !current(session)) return;
        try {
            watching.set(true);
            session.pool().run(client -> {
                client.ping();
                return null;
            });
        } catch (IOException | RuntimeException lost) {
            if (watched == session && current(session)) {
                watched = null;
                tasks.submit(() -> list(null));
            }
        } finally {
            watching.set(false);
        }
    }

    /** The local folder chosen, whether or not it still exists; null when none is. */
    public Path localFolder() {
        return clientDirectory;
    }

    /** Opens another local folder, or none, and lists it. Nothing on the server changes. */
    public void setLocalFolder(Path folder) {
        clientDirectory = folder == null ? null : folder.toAbsolutePath().normalize();
        refreshLocal();
    }

    /** Lists the local folder again, without asking the server for anything. */
    public void refreshLocal() {
        tasks.submit(() -> {
            Path chosen = clientDirectory;
            Path shown = present(chosen);
            emit(new LocalListed(chosen, shown, entries(shown, null)));
        });
    }

    /**
     * The local and server folders as one event. The local folder is read once, so the folder
     * chosen, the folder shown and its files agree even when another folder is chosen meanwhile.
     */
    private DirectorySynced synced(String highlight, List<FileEntry> remote, boolean serverIsLocal, String serverFolder) {
        Path chosen = clientDirectory;
        Path shown = present(chosen);
        return new DirectorySynced(chosen, shown, entries(shown, highlight), remote, serverIsLocal, serverFolder);
    }

    /** The local folder if it is still there to be shown; null when none is open or it has gone. */
    private Path openFolder() {
        return present(clientDirectory);
    }

    private static Path present(Path folder) {
        return folder != null && Files.isDirectory(folder) ? folder : null;
    }

    public void addListener(Consumer<ProtocolEvent> listener) {
        listeners.add(listener);
    }

    public void removeListener(Consumer<ProtocolEvent> listener) {
        listeners.remove(listener);
    }

    /** Also shows every frame to {@code tap}, as the client gives it: for tests of what the inspector is fed. */
    public void setFrameTap(FrameTap tap) {
        this.tap = tap == null ? FrameTap.NONE : tap;
    }

    public boolean isTransferActive() {
        return transfersWaiting.get() > 0;
    }

    private void emit(ProtocolEvent event) {
        deliver.execute(() -> {
            for (Consumer<ProtocolEvent> listener : listeners) listener.accept(event);
        });
    }

    // ------------------------------------------------------------------ frames, for the inspector

    /**
     * The frames of one operation as they pass, with a run of DATA frames shown as one entry. A
     * client is used by one thread at a time and calls its tap on that thread, so the operation
     * running on the thread is the one the frame belongs to.
     */
    private final class Trace {
        /** A run of DATA frames in one direction, shown as one entry when it ends. */
        FrameTap.Direction runDirection;
        int runFrames, runFirstLength;
        long runBytes;

        void frame(FrameTap.Direction direction, FrameType type, int length, byte[] payload) {
            if (type == FrameType.DATA) {
                if (runFrames > 0 && runDirection != direction) flush();
                if (runFrames == 0) {
                    runDirection = direction;
                    runFirstLength = length;
                }
                runFrames++;
                runBytes += length;
                return;
            }
            flush();
            show(FrameDissector.dissect(sequence.incrementAndGet(), direction, type, length, payload), direction);
        }

        void flush() {
            if (runFrames == 0) return;
            DissectedFrame run = FrameDissector.dissectDataRun(sequence.incrementAndGet(), runDirection, runFrames, runBytes, runFirstLength);
            runFrames = 0;
            runBytes = 0;
            show(run, runDirection);
        }

        private void show(DissectedFrame frame, FrameTap.Direction direction) {
            emit(direction == FrameTap.Direction.SENT ? new FrameSent(frame) : new FrameReceived(frame));
        }
    }

    private final ThreadLocal<Trace> tracing = new ThreadLocal<>();
    private final java.util.concurrent.atomic.AtomicInteger sequence = new java.util.concurrent.atomic.AtomicInteger();

    /** Every frame of every connection this engine opens comes through here. */
    private void frame(FrameTap.Direction direction, FrameType type, int length, byte[] payload) {
        try {
            tap.frame(direction, type, length, payload == null ? null : payload.clone());
        } catch (RuntimeException ignored) {
            // an outside tap's fault is not this engine's
        }
        if (watching.get()) return;
        Trace trace = tracing.get();
        if (trace != null) trace.frame(direction, type, length, payload);
        else if (type != FrameType.DATA) {
            DissectedFrame alone = FrameDissector.dissect(sequence.incrementAndGet(), direction, type, length, payload);
            emit(direction == FrameTap.Direction.SENT ? new FrameSent(alone) : new FrameReceived(alone));
        }
    }

    /** Starts collecting the frames of one operation on this thread. */
    private Trace begin() {
        Trace trace = new Trace();
        tracing.set(trace);
        return trace;
    }

    /** Ends it, reporting a run of DATA frames still open. */
    private void end(Trace trace) {
        trace.flush();
        tracing.remove();
    }

    // ------------------------------------------------------------------ the server in use

    /**
     * Turns to another server: the connections to the previous one are closed, then this one is
     * listed. With {@code null} it turns to none: the remote listing is emptied, and that is not
     * reported as a failure, since it is what was asked for.
     */
    public void connectTo(Link next) {
        watched = null;
        synchronized (this) {
            if (pool != null) pool.close();
            link = next;
            pool = next == null ? null : new ClientPool(() -> next.connect(this::frame), CONNECTIONS);
            share = null;
            folder = "";
        }
        if (next == null) {
            tasks.submit(() -> {
                emit(new SharesListed(List.of(), null));
                emit(synced(null, List.of(), false, ""));
            });
        } else {
            refresh();
        }
    }

    /** The share whose files are shown, or null before the first listing. */
    public synchronized String selectedShare() {
        return share;
    }

    public void selectShare(String name) {
        synchronized (this) {
            if (!java.util.Objects.equals(share, name)) folder = "";
            share = name;
        }
        refresh();
    }

    /** The folder of the selected share being shown: "" for the share's own folder. */
    public synchronized String serverFolder() {
        return folder;
    }

    /** Shows another folder of the selected share: a path inside it, "" for its own folder. */
    public void openServerFolder(String path) {
        synchronized (this) {
            folder = path == null ? "" : path;
        }
        refresh();
    }

    /** What one operation works with, read once so that switching servers meanwhile cannot redirect it. */
    private record Session(Link link, ClientPool pool, String share, String folder) {
    }

    private synchronized Session session() {
        return new Session(link, pool, share, folder);
    }

    /**
     * False once another server (or none) has been chosen since {@code session} was read. A
     * listing still running against the old server then says nothing: its failure, often late
     * (a name that takes seconds not to resolve), would overwrite what the new choice reports.
     */
    private synchronized boolean current(Session session) {
        return link == session.link();
    }

    // ------------------------------------------------------------------ listing

    /** Lists the shares and the files of the selected one. */
    public void refresh() {
        tasks.submit(() -> list(null));
    }

    private void list(String highlight) {
        Trace trace = begin();
        try {
            listTraced(highlight);
        } finally {
            end(trace);
        }
    }

    private void listTraced(String highlight) {
        Session session = session();
        if (session.pool() == null) {
            emit(synced(highlight, List.of(), false, ""));
            emit(new LocalError(Operation.LIST, "", "Not connected to a server"));
            return;
        }
        long started = System.nanoTime();
        String shown = session.share();
        try {
            List<Messages.ShareEntry> shares = session.pool().run(Client::listShares);
            List<ShareInfo> infos = new ArrayList<>();
            for (Messages.ShareEntry each : shares) {
                infos.add(new ShareInfo(each.name(), each.access() == Messages.ACCESS_READ_WRITE, each.capacity(), each.used()));
            }
            // Keep the user's share while the server still offers it; otherwise the first.
            String wanted = shown, in = session.folder();
            if (wanted == null || infos.stream().noneMatch(s -> s.name().equals(wanted))) {
                shown = infos.isEmpty() ? null : infos.get(0).name();
                in = "";
                synchronized (this) {
                    if (link == session.link()) {
                        share = shown;
                        folder = "";
                    }
                }
            }
            if (!current(session)) return;
            if (!session.link().local()) watched = session;
            emit(new Connected(session.link().host(), session.link().port(), "", Operation.LIST, Instant.now()));
            emit(new SharesListed(infos, shown));
            if (shown == null) {
                emit(synced(highlight, List.of(), session.link().local(), ""));
                emit(new LocalError(Operation.LIST, "", "This key has no share on " + where(session.link())));
                return;
            }
            String of = shown;
            List<Messages.FileEntry> files;
            String[] at = {in};
            while (true) {
                try {
                    files = session.pool().run(client -> client.listAll(of, at[0]));
                    break;
                } catch (RequestFailedException gone) {
                    // The folder shown was deleted or moved away meanwhile: its nearest folder that is left.
                    if (gone.error != ErrorCode.NOT_FOUND || at[0].isEmpty()) throw gone;
                    at[0] = Names.parentPath(at[0]);
                    synchronized (this) {
                        if (link == session.link() && of.equals(share)) folder = at[0];
                    }
                }
            }
            List<FileEntry> remote = new ArrayList<>();
            for (Messages.FileEntry file : files) {
                boolean hi = file.name().equals(highlight);
                remote.add(file.folder()
                        ? new FileEntry(file.name(), -1, file.modifiedMillis(), "FOLDER", "", hi, true, true)
                        : new FileEntry(file.name(), file.size(), file.modifiedMillis(), inferFormatBadge(file.name()),
                        hi ? "Transferred" : "ON SERVER", hi, true));
            }
            remote.sort(Comparator.comparing(FileEntry::name, String.CASE_INSENSITIVE_ORDER));
            if (!current(session)) return;
            emit(synced(highlight, remote, session.link().local(), at[0]));
            emit(new TransferCompleted(Operation.LIST, shown, files.size(), elapsedMs(started)));
        } catch (RequestFailedException refused) {
            if (!current(session)) return;
            emit(synced(highlight, List.of(), session.link().local(), ""));
            emit(refusal(Operation.LIST, shown == null ? "" : shown, refused));
        } catch (IOException | RuntimeException failure) {
            if (!current(session)) return;
            watched = null;
            emit(synced(highlight, List.of(), session.link().local(), ""));
            emit(new LocalError(Operation.LIST, shown == null ? "" : shown,
                    "Couldn't list " + where(session.link()) + ": " + Failures.describe(failure)));
        }
    }

    // ------------------------------------------------------------------ transfers

    /** Sends a file of the local folder to the folder of the selected share being shown. */
    public void upload(String filename, boolean replace) {
        Path source = localFile(filename);
        if (source == null) {
            tasks.submit(() -> emit(new LocalError(Operation.UPLOAD, filename, "There is no local file \"" + filename + "\"")));
            return;
        }
        uploadFile(source, replace);
    }

    /** Sends each file, one after the other, to the folder being shown. */
    public void uploadFiles(List<Path> sources) {
        uploadFiles(sources, serverFolder());
    }

    /** Sends each file, or folder with what is in it, one after the other, into {@code folder} of the selected share. */
    public void uploadFiles(List<Path> sources, String folder) {
        for (Path source : sources) {
            if (Files.isDirectory(source, LinkOption.NOFOLLOW_LINKS)) uploadFolder(source, folder);
            else uploadFile(source, Names.join(folder, nfc(source.getFileName())), false);
        }
    }

    /** Sends any local file to the folder being shown, under its own name. */
    public void uploadFile(Path source, boolean replace) {
        uploadFile(source, Names.join(serverFolder(), nfc(source.getFileName())), replace);
    }

    /** A local name as it is sent: in NFC (specification 5.1, rule 10). macOS may hand it over in another form. */
    private static String nfc(Path name) {
        return Normalizer.normalize(String.valueOf(name), Normalizer.Form.NFC);
    }

    /**
     * Sends any local file, wherever it is, to {@code path} in the selected share: a file name,
     * or a path into one of its folders.
     */
    public void uploadFile(Path source, String path, boolean replace) {
        if (Files.isDirectory(source, LinkOption.NOFOLLOW_LINKS)) {
            uploadFolder(source, Names.parentPath(path));
            return;
        }
        String filename = Names.lastSegment(path);
        transfer(Operation.UPLOAD, path, () -> {
            try {
                Session session = ready(Operation.UPLOAD, filename);
                if (session == null) return;
                if (!Files.isRegularFile(source, LinkOption.NOFOLLOW_LINKS)) {
                    emit(new LocalError(Operation.UPLOAD, filename, "There is no local file \"" + filename + "\""));
                    return;
                }
                if (!isPlainFileName(filename) || filename.startsWith(".")) {
                    emit(new LocalError(Operation.UPLOAD, filename,
                            "A file on a server can't be named \"" + filename + "\": a name can't start with \".\" or contain \"/\" or \"\\\". Rename it first."));
                    return;
                }
                long started = System.nanoTime();
                long size = Files.size(source);
                Meter meter = new Meter(Operation.UPLOAD, filename, filename + " → " + session.share() + "/" + path, "SENDING");
                long resumedAt;
                Trace trace = begin();
                try {
                    resumedAt = session.pool().run(client ->
                            client.upload(session.share(), path, source, replace, true, meter));
                } finally {
                    end(trace);
                }
                meter.finish(size);
                emit(new TransferCompleted(Operation.UPLOAD, filename, size, elapsedMs(started),
                        resumedAt > 0 ? "Continued an earlier upload from " + resumedAt + " bytes" : null));
                list(Names.parentPath(path).equals(serverFolder()) ? filename : null);
            } catch (TransferCancelledException cancelled) {
                emit(new TransferCancelled(Operation.UPLOAD, filename, "Uploading it again continues from where it stopped"));
                list(null);
            } catch (RequestFailedException refused) {
                if (refused.error == ErrorCode.ALREADY_EXISTS && !replace) emit(new ReplaceNeeded(Operation.UPLOAD, path, null, source));
                else emit(refusal(Operation.UPLOAD, filename, refused));
            } catch (IOException | RuntimeException failure) {
                emit(new LocalError(Operation.UPLOAD, filename, "Upload failed: " + Failures.describe(failure)));
            }
        });
    }

    /**
     * Fetches a file of the selected share into the local folder, under its own name: the last
     * segment of {@code path}.
     */
    public void download(String path, boolean replace) {
        download(path, null, replace);
    }

    /**
     * Fetches a file of the selected share into {@code into}, a folder inside the open local
     * folder (null for the open folder itself), under its own name.
     */
    public void download(String path, Path into, boolean replace) {
        String filename = Names.lastSegment(path);
        transfer(Operation.DOWNLOAD, filename, () -> {
            try {
                Session session = ready(Operation.DOWNLOAD, filename);
                if (session == null) return;
                if (openFolder() == null) {
                    emit(new LocalError(Operation.DOWNLOAD, filename, clientDirectory == null
                            ? "No local folder is open; nothing was fetched"
                            : "The local folder is no longer there; nothing was fetched"));
                    return;
                }
                // The name comes from a server. It is used as a local file name only if it is one,
                // and the path is sent only if it is one (5.2): ".." never leaves this machine.
                Path folder = into == null ? openFolder() : localFolderInside(into);
                Path target = Names.whyInvalidPath(Names.normalize(path), Names.MAX_WIRE_BYTES) == null && folder != null
                        ? localTarget(folder, filename) : null;
                if (target == null) {
                    emit(new LocalError(Operation.DOWNLOAD, filename, "That name can't be used for a local file; nothing was fetched"));
                    return;
                }
                if (Files.exists(target, LinkOption.NOFOLLOW_LINKS)) {
                    if (!Files.isRegularFile(target, LinkOption.NOFOLLOW_LINKS)) {
                        emit(new LocalError(Operation.DOWNLOAD, filename, "\"" + filename + "\" in the local folder is not a file"));
                        return;
                    }
                    if (!replace) {
                        emit(new ReplaceNeeded(Operation.DOWNLOAD, path, null, into));
                        return;
                    }
                }
                long started = System.nanoTime();
                Meter meter = new Meter(Operation.DOWNLOAD, filename, session.share() + "/" + path + " → " + filename, "RECEIVING");
                Client.Downloaded done;
                Trace trace = begin();
                try {
                    done = session.pool().run(client ->
                            client.download(session.share(), path, target, true, meter));
                } finally {
                    end(trace);
                }
                meter.finish(done.size());
                emit(new TransferCompleted(Operation.DOWNLOAD, filename, done.size(), elapsedMs(started),
                        done.resumedFrom() > 0 ? "Continued an earlier download from " + done.resumedFrom() + " bytes" : null));
                list(filename);
            } catch (RequestFailedException refused) {
                emit(refusal(Operation.DOWNLOAD, filename, refused));
            } catch (TransferCancelledException cancelled) {
                emit(new TransferCancelled(Operation.DOWNLOAD, filename, "Downloading it again continues from where it stopped"));
                list(null);
            } catch (IOException | RuntimeException failure) {
                emit(new LocalError(Operation.DOWNLOAD, filename, "Download failed: " + Failures.describe(failure)));
            }
        });
    }

    /** A transfer asked for: waiting its turn, or running. */
    private static final class Queued {
        final long id;
        final Operation command;
        final String name;
        volatile boolean cancelled;

        Queued(long id, Operation command, String name) {
            this.id = id;
            this.command = command;
            this.name = name;
        }
    }

    /** Thrown from a transfer's progress when it has been cancelled: the connection is left, and what arrived is kept for resume. */
    private static final class TransferCancelledException extends RuntimeException {
        TransferCancelledException() {
            super("cancelled", null, false, false);
        }
    }

    private final List<Queued> queue = new ArrayList<>();
    private final java.util.concurrent.atomic.AtomicLong queuedIds = new java.util.concurrent.atomic.AtomicLong();
    private volatile Queued running;

    /** Queues a transfer behind any already asked for; they run one at a time, in order. */
    private void transfer(Operation command, String filename, Runnable work) {
        Queued item = new Queued(queuedIds.incrementAndGet(), command, filename);
        synchronized (queue) {
            queue.add(item);
        }
        transfersWaiting.incrementAndGet();
        emitQueue();
        try {
            transfers.submit(() -> {
                try {
                    if (item.cancelled) return;
                    running = item;
                    emitQueue();
                    work.run();
                } finally {
                    running = null;
                    synchronized (queue) {
                        queue.remove(item);
                    }
                    transfersWaiting.decrementAndGet();
                    emitQueue();
                }
            });
        } catch (java.util.concurrent.RejectedExecutionException closed) {
            synchronized (queue) {
                queue.remove(item);
            }
            transfersWaiting.decrementAndGet();
        }
    }

    /** Between the files of a folder transfer, so that one of many small files stops too. */
    private void checkCancelled() {
        Queued current = running;
        if (current != null && current.cancelled) throw new TransferCancelledException();
    }

    private void emitQueue() {
        List<QueuedTransfer> shown = new ArrayList<>();
        Queued now = running;
        synchronized (queue) {
            for (Queued q : queue) {
                if (!q.cancelled) shown.add(new QueuedTransfer(q.id, q.command, q.name, q == now));
            }
        }
        emit(new TransfersQueued(List.copyOf(shown)));
    }

    /**
     * Stops a transfer: one waiting is dropped; the one running stops at its next chunk, and
     * what it moved is kept, so asking for it again continues from there.
     */
    public void cancelTransfer(long id) {
        synchronized (queue) {
            for (Queued q : queue) if (q.id == id) q.cancelled = true;
        }
        emitQueue();
    }

    /** Cancels the transfer running and every one waiting. */
    public void cancelAllTransfers() {
        synchronized (queue) {
            for (Queued q : queue) q.cancelled = true;
        }
        emitQueue();
    }

    // ------------------------------------------------------------------ changes on the server

    /** Renames a file or folder of the selected share, or moves it: both are paths inside the share. */
    public void renameRemote(String from, String to, boolean replace) {
        tasks.submit(() -> {
            Session session = ready(Operation.RENAME, from);
            if (session == null) return;
            long started = System.nanoTime();
            Trace trace = begin();
            try {
                try {
                    session.pool().run(client -> {
                        client.rename(session.share(), from, to, replace);
                        return null;
                    });
                } finally {
                    end(trace);
                }
                emit(new TransferCompleted(Operation.RENAME, Names.lastSegment(to), 0, elapsedMs(started),
                        Names.parentPath(from).equals(Names.parentPath(to)) ? null : "Moved to " + shownFolder(Names.parentPath(to))));
                list(Names.parentPath(to).equals(serverFolder()) ? Names.lastSegment(to) : null);
            } catch (RequestFailedException refused) {
                if (refused.error == ErrorCode.ALREADY_EXISTS && !replace) emit(new ReplaceNeeded(Operation.RENAME, to, from));
                else emit(refusal(Operation.RENAME, Names.lastSegment(from), refused));
            } catch (IOException | RuntimeException failure) {
                emit(new LocalError(Operation.RENAME, from, "Rename failed: " + Failures.describe(failure)));
            }
        });
    }

    public void deleteRemote(String path) {
        deleteRemote(path, false);
    }

    /**
     * Deletes a file or folder of the selected share. A folder with anything in it goes only with
     * {@code recursive}, and then with everything in it.
     */
    public void deleteRemote(String path, boolean recursive) {
        String filename = Names.lastSegment(path);
        tasks.submit(() -> {
            Session session = ready(Operation.DELETE, filename);
            if (session == null) return;
            long started = System.nanoTime();
            Trace trace = begin();
            try {
                try {
                    session.pool().run(client -> {
                        client.delete(session.share(), path, recursive);
                        return null;
                    });
                } finally {
                    end(trace);
                }
                emit(new TransferCompleted(Operation.DELETE, filename, 0, elapsedMs(started)));
                list(null);
            } catch (RequestFailedException refused) {
                emit(refusal(Operation.DELETE, filename, refused));
            } catch (IOException | RuntimeException failure) {
                emit(new LocalError(Operation.DELETE, filename, "Delete failed: " + Failures.describe(failure)));
            }
        });
    }

    /**
     * Deletes several files and folders of the selected share, one after the other, as one
     * operation: the folders in {@code folders} with everything in them. One listing follows,
     * and one result says what went and what didn't.
     */
    public void deleteRemote(List<String> paths, java.util.Set<String> folders) {
        if (paths.size() == 1) {
            deleteRemote(paths.get(0), folders.contains(paths.get(0)));
            return;
        }
        String shown = paths.size() + " items";
        tasks.submit(() -> {
            Session session = ready(Operation.DELETE, shown);
            if (session == null) return;
            long started = System.nanoTime();
            List<String> kept = new ArrayList<>();
            Trace trace = begin();
            try {
                for (String path : paths) {
                    try {
                        session.pool().run(client -> {
                            client.delete(session.share(), path, folders.contains(path));
                            return null;
                        });
                    } catch (RequestFailedException refused) {
                        if (refused.fatal || refused.error == null) throw refused;
                        kept.add(Names.lastSegment(path) + " (" + Refusals.reason(refused.error) + ")");
                    }
                }
            } catch (RequestFailedException refused) {
                emit(refusal(Operation.DELETE, shown, refused));
                list(null);
                return;
            } catch (IOException | RuntimeException failure) {
                emit(new LocalError(Operation.DELETE, shown, "Delete failed: " + Failures.describe(failure)));
                list(null);
                return;
            } finally {
                end(trace);
            }
            int gone = paths.size() - kept.size();
            emit(new TransferCompleted(Operation.DELETE, gone + (gone == 1 ? " item" : " items"), 0, elapsedMs(started),
                    kept.isEmpty() ? null : kept.size() + " not deleted: " + summary(kept)));
            list(null);
        });
    }

    /**
     * Moves several files and folders of the selected share into {@code into}, one after the
     * other, as one operation. One that would replace something there is not moved.
     */
    public void moveRemote(List<String> paths, String into) {
        if (paths.size() == 1) {
            renameRemote(paths.get(0), Names.join(into, Names.lastSegment(paths.get(0))), false);
            return;
        }
        String shown = paths.size() + " items";
        tasks.submit(() -> {
            Session session = ready(Operation.RENAME, shown);
            if (session == null) return;
            long started = System.nanoTime();
            List<String> kept = new ArrayList<>();
            Trace trace = begin();
            try {
                for (String path : paths) {
                    if (Names.parentPath(path).equals(into)) continue;
                    try {
                        session.pool().run(client -> {
                            client.rename(session.share(), path, Names.join(into, Names.lastSegment(path)), false);
                            return null;
                        });
                    } catch (RequestFailedException refused) {
                        if (refused.fatal || refused.error == null) throw refused;
                        kept.add(Names.lastSegment(path) + " (" + Refusals.reason(refused.error) + ")");
                    }
                }
            } catch (RequestFailedException refused) {
                emit(refusal(Operation.RENAME, shown, refused));
                list(null);
                return;
            } catch (IOException | RuntimeException failure) {
                emit(new LocalError(Operation.RENAME, shown, "Move failed: " + Failures.describe(failure)));
                list(null);
                return;
            } finally {
                end(trace);
            }
            int moved = paths.size() - kept.size();
            emit(new TransferCompleted(Operation.RENAME, moved + (moved == 1 ? " item" : " items"), 0, elapsedMs(started),
                    "Moved to " + shownFolder(into) + (kept.isEmpty() ? "" : "; " + kept.size() + " not moved: " + summary(kept))));
            list(null);
        });
    }

    /** Makes a folder in the selected share. The folder it goes in must exist. */
    public void mkdirRemote(String path) {
        String name = Names.lastSegment(path);
        tasks.submit(() -> {
            Session session = ready(Operation.MKDIR, name);
            if (session == null) return;
            long started = System.nanoTime();
            Trace trace = begin();
            try {
                try {
                    session.pool().run(client -> {
                        client.mkdir(session.share(), path);
                        return null;
                    });
                } finally {
                    end(trace);
                }
                emit(new TransferCompleted(Operation.MKDIR, name, 0, elapsedMs(started)));
                list(Names.parentPath(path).equals(serverFolder()) ? name : null);
            } catch (RequestFailedException refused) {
                emit(refusal(Operation.MKDIR, name, refused));
            } catch (IOException | RuntimeException failure) {
                emit(new LocalError(Operation.MKDIR, name, "Couldn't make the folder: " + Failures.describe(failure)));
            }
        });
    }

    /**
     * Counts what a folder of the selected share holds, at every depth, and reports it as a
     * {@link FolderCounted}: what the question before deleting it says.
     */
    public void countRemote(String path) {
        countRemote(List.of(path));
    }

    /** Counts several folders together: one {@link FolderCounted} for all of them. */
    public void countRemote(List<String> paths) {
        String name = paths.size() == 1 ? Names.lastSegment(paths.get(0)) : paths.size() + " folders";
        tasks.submit(() -> {
            Session session = ready(Operation.DELETE, name);
            if (session == null) return;
            try {
                long[] counted = new long[3];
                for (String path : paths) {
                    long[] one = session.pool().run(client -> count(client, session.share(), path));
                    for (int i = 0; i < 3; i++) counted[i] += one[i];
                }
                emit(new FolderCounted(List.copyOf(paths), counted[0], counted[1], counted[2]));
            } catch (RequestFailedException refused) {
                emit(refusal(Operation.DELETE, name, refused));
            } catch (IOException | RuntimeException failure) {
                emit(new LocalError(Operation.DELETE, name, "Couldn't look inside the folder: " + Failures.describe(failure)));
            }
        });
    }

    /** Files, folders and bytes under {@code path}, by listing each folder in turn. */
    private static long[] count(Client client, String share, String path) throws IOException {
        long[] totals = new long[3];
        java.util.ArrayDeque<String> waiting = new java.util.ArrayDeque<>(List.of(path));
        while (!waiting.isEmpty()) {
            String at = waiting.poll();
            for (Messages.FileEntry entry : client.listAll(share, at)) {
                if (entry.folder()) {
                    totals[1]++;
                    waiting.add(Names.join(at, entry.name()));
                } else {
                    totals[0]++;
                    totals[2] += entry.size();
                }
            }
        }
        return totals;
    }

    /**
     * The folders directly inside {@code path} of the selected share, by name in the server's
     * order. Blocks: for a dialog's background thread. Throws if the server refuses or fails.
     */
    public List<String> remoteFolders(String path) throws IOException {
        Session session = session();
        if (session.pool() == null || session.share() == null) throw new IOException("Not connected to a share");
        List<String> folders = new ArrayList<>();
        for (Messages.FileEntry entry : session.pool().run(client -> client.listAll(session.share(), path))) {
            if (entry.folder()) folders.add(entry.name());
        }
        return folders;
    }

    /**
     * Uploads a local folder with everything in it into {@code into} of the selected share: the
     * folder is made there, then each folder inside it, then each file, one at a time. Hidden
     * entries and links are left out; a file already on the server is not replaced, and is
     * counted as skipped. What happened is reported once, at the end.
     */
    public void uploadFolder(Path source, String into) {
        String top = nfc(source.getFileName());
        transfer(Operation.UPLOAD, top, () -> {
            Session session = ready(Operation.UPLOAD, top);
            if (session == null) return;
            long started = System.nanoTime();
            long[] sent = new long[2];  // files, bytes
            List<String> skipped = new ArrayList<>();
            try {
                if (!isPlainFileName(top) || top.startsWith(".")) {
                    emit(new LocalError(Operation.UPLOAD, top, "A folder on a server can't be named \"" + top + "\""));
                    return;
                }
                String root = Names.join(into, top);
                Trace trace = begin();
                try {
                    makeFolder(session, root);
                    uploadTree(session, source, root, sent, skipped);
                } finally {
                    end(trace);
                }
                emit(new TransferCompleted(Operation.UPLOAD, top, sent[1], elapsedMs(started),
                        sent[0] + (sent[0] == 1 ? " file" : " files")
                                + (skipped.isEmpty() ? "" : "; " + skipped.size() + " left out: " + summary(skipped))));
                list(into.equals(serverFolder()) ? top : null);
            } catch (TransferCancelledException cancelled) {
                emit(new TransferCancelled(Operation.UPLOAD, top, sent[0] + (sent[0] == 1 ? " file was" : " files were")
                        + " sent before it stopped; uploading the folder again sends the rest"));
                list(null);
            } catch (RequestFailedException refused) {
                emit(refusal(Operation.UPLOAD, top, refused));
                list(null);
            } catch (IOException | RuntimeException failure) {
                emit(new LocalError(Operation.UPLOAD, top, "Folder upload stopped after " + sent[0] + " files: " + Failures.describe(failure)));
                list(null);
            }
        });
    }

    private static String summary(List<String> names) {
        return names.size() <= 3 ? String.join(", ", names) : String.join(", ", names.subList(0, 3)) + ", …";
    }

    /** MKDIR, where a folder already there is as good as a new one. */
    private void makeFolder(Session session, String path) throws IOException {
        try {
            session.pool().run(client -> {
                client.mkdir(session.share(), path);
                return null;
            });
        } catch (RequestFailedException refused) {
            if (refused.error != ErrorCode.ALREADY_EXISTS) throw refused;
            // A file of that name makes the uploads into it fail with NOT_FOUND, said for each.
        }
    }

    private void uploadTree(Session session, Path folder, String path, long[] sent, List<String> skipped) throws IOException {
        List<Path> children = new ArrayList<>();
        try (DirectoryStream<Path> entries = Files.newDirectoryStream(folder)) {
            for (Path entry : entries) children.add(entry);
        }
        children.sort(Comparator.comparing(c -> c.getFileName().toString()));
        for (Path child : children) {
            checkCancelled();
            String name = nfc(child.getFileName());
            String target = Names.join(path, name);
            if (name.startsWith(".") || Files.isHidden(child) || Files.isSymbolicLink(child)) continue;
            if (Names.whyInvalidPath(target, Names.MAX_WIRE_BYTES) != null) {
                skipped.add(name);
                continue;
            }
            if (Files.isDirectory(child, LinkOption.NOFOLLOW_LINKS)) {
                makeFolder(session, target);
                uploadTree(session, child, target, sent, skipped);
            } else if (Files.isRegularFile(child, LinkOption.NOFOLLOW_LINKS)) {
                long size = Files.size(child);
                Meter meter = new Meter(Operation.UPLOAD, name, name + " → " + session.share() + "/" + target, "SENDING");
                try {
                    session.pool().run(client -> client.upload(session.share(), target, child, false, true, meter));
                    meter.finish(size);
                    sent[0]++;
                    sent[1] += size;
                } catch (RequestFailedException refused) {
                    if (refused.fatal || refused.error == null) throw refused;
                    skipped.add(name + " (" + Refusals.reason(refused.error) + ")");
                }
            }
        }
    }

    /**
     * Downloads a folder of the selected share with everything in it into {@code into} (a folder
     * inside the open local folder; null for the open folder itself): the folder is made there,
     * then each folder inside it, then each file. A name that can't be a local file name is
     * left out; a file already here is not replaced, and is counted as skipped. Each file is
     * checked against its SHA-256 as any download is.
     */
    public void downloadFolder(String path, Path into) {
        String top = Names.lastSegment(path);
        transfer(Operation.DOWNLOAD, top, () -> {
            Session session = ready(Operation.DOWNLOAD, top);
            if (session == null) return;
            long started = System.nanoTime();
            long[] got = new long[2]; // files, bytes
            List<String> skipped = new ArrayList<>();
            try {
                Path base = into == null ? openFolder() : localFolderInside(into);
                Path root = base == null ? null : localTarget(base, top);
                if (root == null) {
                    emit(new LocalError(Operation.DOWNLOAD, top, base == null ? "No local folder is open; nothing was fetched"
                            : "\"" + top + "\" can't be a local folder name; nothing was fetched"));
                    return;
                }
                if (Files.exists(root, LinkOption.NOFOLLOW_LINKS) && !Files.isDirectory(root, LinkOption.NOFOLLOW_LINKS)) {
                    emit(new LocalError(Operation.DOWNLOAD, top, "\"" + top + "\" in the local folder is a file, not a folder"));
                    return;
                }
                Trace trace = begin();
                try {
                    Files.createDirectories(root);
                    java.util.ArrayDeque<Object[]> waiting = new java.util.ArrayDeque<>();
                    waiting.add(new Object[]{path, root});
                    while (!waiting.isEmpty()) {
                        Object[] next = waiting.poll();
                        String at = (String) next[0];
                        Path here = (Path) next[1];
                        for (Messages.FileEntry entry : session.pool().run(client -> client.listAll(session.share(), at))) {
                            checkCancelled();
                            String child = Names.join(at, entry.name());
                            Path local = localTarget(here, entry.name());
                            if (local == null) {
                                skipped.add(entry.name());
                            } else if (entry.folder()) {
                                if (Files.exists(local, LinkOption.NOFOLLOW_LINKS) && !Files.isDirectory(local, LinkOption.NOFOLLOW_LINKS)) {
                                    skipped.add(entry.name());
                                    continue;
                                }
                                Files.createDirectories(local);
                                waiting.add(new Object[]{child, local});
                            } else if (Files.exists(local, LinkOption.NOFOLLOW_LINKS)) {
                                skipped.add(entry.name() + " (already here)");
                            } else {
                                Meter meter = new Meter(Operation.DOWNLOAD, entry.name(), session.share() + "/" + child + " → " + entry.name(), "RECEIVING");
                                try {
                                    Client.Downloaded done = session.pool().run(client -> client.download(session.share(), child, local, true, meter));
                                    meter.finish(done.size());
                                    got[0]++;
                                    got[1] += done.size();
                                } catch (RequestFailedException refused) {
                                    if (refused.fatal || refused.error == null) throw refused;
                                    skipped.add(entry.name() + " (" + Refusals.reason(refused.error) + ")");
                                }
                            }
                        }
                    }
                } finally {
                    end(trace);
                }
                emit(new TransferCompleted(Operation.DOWNLOAD, top, got[1], elapsedMs(started),
                        got[0] + (got[0] == 1 ? " file" : " files")
                                + (skipped.isEmpty() ? "" : "; " + skipped.size() + " left out: " + summary(skipped))));
                list(top);
            } catch (TransferCancelledException cancelled) {
                emit(new TransferCancelled(Operation.DOWNLOAD, top, got[0] + (got[0] == 1 ? " file was" : " files were")
                        + " fetched before it stopped; downloading the folder again fetches the rest"));
                list(null);
            } catch (RequestFailedException refused) {
                emit(refusal(Operation.DOWNLOAD, top, refused));
            } catch (IOException | RuntimeException failure) {
                emit(new LocalError(Operation.DOWNLOAD, top, "Folder download stopped after " + got[0] + " files: " + Failures.describe(failure)));
                list(null);
            }
        });
    }

    /** How a folder of the share is named to the user: "the share's own folder" for "". */
    private String shownFolder(String path) {
        return path.isEmpty() ? "the top of " + (session().share() == null ? "the share" : session().share()) : path;
    }

    /** The session an operation on a share needs, or null after saying why there is none. */
    private Session ready(Operation command, String filename) {
        Session session = session();
        if (session.pool() == null) {
            emit(new LocalError(command, filename, "Not connected to a server"));
            return null;
        }
        if (session.share() == null) {
            emit(new LocalError(command, filename, "No share is selected"));
            return null;
        }
        return session;
    }

    private static Refused refusal(Operation command, String filename, RequestFailedException refused) {
        String reason = refused.error == null
                ? "the server answered an error this client doesn't know (" + refused.getMessage() + ")"
                : Refusals.reason(refused.error);
        return new Refused(command, filename, refused.error, refused.fatal,
                "Refused: " + reason + (refused.fatal ? " (the server closed the connection)" : ""));
    }

    private static String where(Link link) {
        return link.local() ? "the bundled server" : link.host() + ":" + link.port();
    }

    private static long elapsedMs(long startedNanos) {
        return Math.max(1, (System.nanoTime() - startedNanos) / 1_000_000L);
    }

    /** Turns the client's progress calls into about thirty events a second, and one at the end. */
    private final class Meter implements Progress {
        private final Operation command;
        private final String filename, detail, label;
        private final long started = System.nanoTime();
        private long lastEmit;

        Meter(Operation command, String filename, String detail, String label) {
            this.command = command;
            this.filename = filename;
            this.detail = detail;
            this.label = label;
        }

        @Override
        public void moved(long done, long total) {
            Queued current = running;
            if (current != null && current.cancelled) throw new TransferCancelledException();
            long now = System.nanoTime();
            if (done < total && now - lastEmit < PROGRESS_EVERY_NANOS) return;
            lastEmit = now;
            emit(new ChunkProgress(telemetry(done, total, done < total)));
        }

        /** A file of no bytes makes no progress calls; its transfer is still shown as finished. */
        void finish(long total) {
            if (total == 0) emit(new ChunkProgress(telemetry(0, 0, false)));
        }

        private TransferTelemetry telemetry(long done, long total, boolean active) {
            double seconds = Math.max(1e-6, (System.nanoTime() - started) / 1e9);
            int chunk = Frames.MAX_PAYLOAD;
            return new TransferTelemetry(command, filename, detail, done, total,
                    (int) Math.min(Integer.MAX_VALUE, (done + chunk - 1) / chunk),
                    (int) Math.min(Integer.MAX_VALUE, Math.max(1, (total + chunk - 1) / chunk)),
                    chunk, done * 8 / 1e6 / seconds, active ? label : "COMPLETE", active, false);
        }
    }

    // ------------------------------------------------------------------ the local folder

    /**
     * True for a name that stays inside its folder: no folder separators, and not "." or "..".
     */
    public static boolean isPlainFileName(String name) {
        return name != null && !name.isBlank()
                && name.indexOf('/') < 0 && name.indexOf('\\') < 0 && name.indexOf('\0') < 0
                && !name.equals(".") && !name.equals("..");
    }

    /**
     * The file a name stands for in the local folder, or null if the name could mean anything
     * else: a path, a hidden file (where unfinished downloads are kept), or something this
     * system cannot hold as one file name.
     */
    private Path localFile(String name) {
        Path folder = clientDirectory;
        if (folder == null || !isPlainFileName(name) || name.startsWith(".")) return null;
        // On Windows "a:b" is a hidden stream of "a", "NUL" a device and "a." the file "a" (rule 8).
        if (portus.protocol.Names.windowsRules() && portus.protocol.Names.whyNotOnWindows(name) != null) return null;
        try {
            Path resolved = folder.resolve(name).normalize();
            return folder.equals(resolved.getParent()) && resolved.getFileName().toString().equals(name) ? resolved : null;
        } catch (java.nio.file.InvalidPathException e) {
            return null;
        }
    }

    /**
     * The local folder's files and the folders inside it, folders first. Hidden entries and
     * symbolic links are left out; so is everything when no folder is open.
     */
    public List<FileEntry> localEntries(String highlight) {
        return entries(openFolder(), highlight);
    }

    private List<FileEntry> entries(Path folder, String highlight) {
        if (folder == null) return List.of();
        List<FileEntry> entries = new ArrayList<>();
        try (DirectoryStream<Path> files = Files.newDirectoryStream(folder)) {
            for (Path file : files) {
                try {
                    String name = file.getFileName().toString();
                    if (name.startsWith(".") || Files.isHidden(file)) continue;
                    if (Files.isDirectory(file, LinkOption.NOFOLLOW_LINKS)) {
                        entries.add(new FileEntry(name, -1, Files.getLastModifiedTime(file).toMillis(), "FOLDER", "", false, false, true));
                    } else if (Files.isRegularFile(file, LinkOption.NOFOLLOW_LINKS)) {
                        boolean hi = name.equals(highlight);
                        entries.add(new FileEntry(name, Files.size(file), Files.getLastModifiedTime(file).toMillis(),
                                inferFormatBadge(name), hi ? "Transferred" : "READY", hi, false));
                    }
                } catch (IOException gone) {
                    // removed while being listed: left out
                }
            }
        } catch (IOException unreadable) {
            return List.of();
        }
        entries.sort(Comparator.comparing(FileEntry::isFolder).reversed().thenComparing(FileEntry::name, String.CASE_INSENSITIVE_ORDER));
        return entries;
    }

    /**
     * A name inside {@code folder}, or null if it could mean anything else: the same rules as
     * {@link #localFile}, for any folder.
     */
    private static Path localTarget(Path folder, String name) {
        if (folder == null || !isPlainFileName(name) || name.startsWith(".")) return null;
        if (portus.protocol.Names.windowsRules() && portus.protocol.Names.whyNotOnWindows(name) != null) return null;
        try {
            Path resolved = folder.resolve(name).normalize();
            return folder.equals(resolved.getParent()) && resolved.getFileName().toString().equals(name) ? resolved : null;
        } catch (java.nio.file.InvalidPathException e) {
            return null;
        }
    }

    /** {@code folder} if it is the open local folder or a real folder inside it (no links on the way), else null. */
    private Path localFolderInside(Path folder) {
        Path top = openFolder();
        if (top == null || folder == null) return null;
        Path at = folder.toAbsolutePath().normalize();
        if (!at.startsWith(top)) return null;
        for (Path p = at; !p.equals(top); p = p.getParent()) {
            if (!Files.isDirectory(p, LinkOption.NOFOLLOW_LINKS)) return null;
        }
        return at;
    }

    /** Renames a local file or folder. False if either name is not a plain one, or the new name is taken. */
    public boolean renameLocal(String from, String to) {
        Path source = localFile(from), target = localFile(to);
        if (source == null || target == null || Files.isSymbolicLink(source) || !Files.exists(source, LinkOption.NOFOLLOW_LINKS)) return false;
        try {
            Files.move(source, target); // fails if the name is taken
            return true;
        } catch (IOException e) {
            return false;
        }
    }

    /** Makes a folder in the local folder. False if the name is not a plain one, or is taken. */
    public boolean mkdirLocal(String name) {
        Path target = localFile(name);
        if (target == null) return false;
        try {
            Files.createDirectory(target);
            return true;
        } catch (IOException e) {
            return false;
        }
    }

    /** Whether this system has a Trash the app can move things to: macOS and Windows do, a bare Linux may not. */
    public static boolean canUseTrash() {
        try {
            return java.awt.Desktop.isDesktopSupported() && java.awt.Desktop.getDesktop().isSupported(java.awt.Desktop.Action.MOVE_TO_TRASH);
        } catch (RuntimeException headless) {
            return false;
        }
    }

    public boolean deleteLocal(String filename) {
        return deleteLocal(List.of(filename)).isEmpty();
    }

    /**
     * Moves local files and folders to the Trash where there is one, as Finder does; where there
     * is none they are deleted, folders with everything in them and links never followed.
     *
     * @return the names that could not be removed
     */
    public List<String> deleteLocal(List<String> names) {
        List<String> failed = new ArrayList<>();
        boolean trash = canUseTrash();
        for (String name : names) {
            Path target = localFile(name);
            try {
                if (target == null || !Files.exists(target, LinkOption.NOFOLLOW_LINKS)) {
                    failed.add(name);
                } else if (trash) {
                    if (!java.awt.Desktop.getDesktop().moveToTrash(target.toFile())) failed.add(name);
                } else {
                    deleteTree(target);
                }
            } catch (IOException | RuntimeException e) {
                failed.add(name);
            }
        }
        return failed;
    }

    /**
     * Deletes a local file or folder with everything in it. Links are removed, never followed,
     * and so are Windows junctions ({@link Folders}): the walker would enter one, deleting what
     * it points to, outside the folder chosen.
     */
    private static void deleteTree(Path top) throws IOException {
        if (!Folders.isPlain(top)) {
            Files.delete(top);
            return;
        }
        Files.walkFileTree(top, new java.nio.file.SimpleFileVisitor<>() {
            @Override
            public java.nio.file.FileVisitResult preVisitDirectory(Path dir, java.nio.file.attribute.BasicFileAttributes a) throws IOException {
                if (dir.equals(top) || Folders.isPlain(a)) return java.nio.file.FileVisitResult.CONTINUE;
                Files.delete(dir);
                return java.nio.file.FileVisitResult.SKIP_SUBTREE;
            }

            @Override
            public java.nio.file.FileVisitResult visitFile(Path file, java.nio.file.attribute.BasicFileAttributes a) throws IOException {
                Files.delete(file);
                return java.nio.file.FileVisitResult.CONTINUE;
            }

            @Override
            public java.nio.file.FileVisitResult postVisitDirectory(Path dir, IOException e) throws IOException {
                if (e != null) throw e;
                Files.delete(dir);
                return java.nio.file.FileVisitResult.CONTINUE;
            }
        });
    }

    public static String inferFormatBadge(String filename) {
        int dot = filename.lastIndexOf('.');
        if (dot < 0 || dot == filename.length() - 1) return "RAW";
        return filename.substring(dot + 1).toUpperCase(Locale.ROOT);
    }

    @Override
    public void close() {
        watched = null;
        watch.shutdownNow();
        tasks.shutdownNow();
        transfers.shutdownNow();
        synchronized (this) {
            if (pool != null) pool.close();
            pool = null;
            link = null;
        }
    }
}
