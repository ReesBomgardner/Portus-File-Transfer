package portus.server;

import portus.protocol.Failures;
import portus.protocol.Folders;
import portus.protocol.SafeText;
import portus.protocol.tls.Identity;
import portus.protocol.tls.Tls;
import portus.protocol.FrameType;
import portus.protocol.Frames;
import portus.protocol.Messages;
import portus.protocol.Messages.*;
import portus.protocol.Names;
import portus.protocol.NotPortusException;
import portus.protocol.ProtocolException;
import portus.protocol.ErrorCode;

import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.X509ExtendedTrustManager;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.nio.file.attribute.BasicFileAttributes;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.locks.ReentrantLock;
import java.util.function.LongSupplier;
import java.util.function.Consumer;

import static java.nio.file.LinkOption.NOFOLLOW_LINKS;
import static java.nio.file.StandardCopyOption.ATOMIC_MOVE;
import static java.nio.file.StandardCopyOption.REPLACE_EXISTING;

/**
 * The Portus server (docs/protocol.md): TLS 1.3 with the client's key checked in the
 * handshake (ADR-0001, ADR-0002), then one virtual thread per connection reading frames.
 *
 * <p>Before a peer has proved who it is, it gets very little: a {@link Throttle} decides whether
 * its connection may even start a handshake, the handshake has a deadline, and the first protocol
 * byte is read only after the handshake has succeeded with a key on the authorized list. A key
 * removed from that list is refused from then on, and connections it already has are closed
 * within about a second.
 *
 * <p>Which shares a key may use, and how, is the {@link Policy}'s answer, asked again for every
 * request.
 */
public final class FileServer implements AutoCloseable {

    /** A named directory and what the principal may do in it. */
    /**
     * @param hardLinks whether files with other names (hard links) are served. Off unless the
     *                  configuration allows it: another name can be outside the share, and a
     *                  local user who can write into the share could link any file there.
     */
    public record Share(String name, Path root, boolean writable, long capacity, boolean hardLinks) {
        public Share(String name, Path root, boolean writable, long capacity) {
            this(name, root, writable, capacity, false);
        }
    }

    /**
     * Every bound of section 9, so tests can shorten them. {@code keepFreeBytes}: an upload is
     * refused unless the disk holding its share keeps at least this much free after it.
     */
    public record Limits(long helloMs, long frameMs, int idleSeconds, long stallMs, long minBytesPerSecond,
                         long minTransferMs, int maxConnections, long maxFileSize, int maxNameBytes,
                         long partialRetentionMs, long handshakeMs, int maxPendingPerSource, int maxPending,
                         long revocationCheckMs, long keepFreeBytes) {
        /**
         * No file-size limit by default: the largest size a u64 field can carry in a Java long.
         * What bounds an upload is the share's capacity, if it has one, and the disk's free space.
         */
        public static final long NO_FILE_SIZE_LIMIT = Long.MAX_VALUE;

        /** Free space an upload must leave on its disk by default: 1 GiB, so the audit log and the system keep working. */
        public static final long DEFAULT_KEEP_FREE = 1024L * 1024 * 1024;

        public static Limits defaults() {
            return new Limits(10_000, 10_000, 300, 30_000, 256 * 1024, 120_000, 8,
                    NO_FILE_SIZE_LIMIT, 255, 24 * 60 * 60_000L, 10_000, 8, 64, 500, DEFAULT_KEEP_FREE);
        }
    }

    static final String STAGING_DIRECTORY = ".portus-staging";

    /**
     * Creates the staging folder. On Windows a leading dot hides nothing, so the folder is also
     * given the hidden attribute, so a program watching the share has no reason to look at
     * partial uploads. Where there is no such attribute, the name is enough.
     */
    public static void createStaging(Path staging) throws IOException {
        if (Folders.isPlain(staging)) {
            keepPrivate(staging);
            return;
        }
        try {
            // Atomic: of several uploads starting at once, one creates it. Private where the
            // system has POSIX permissions, so no other account can put anything in it.
            if (POSIX) {
                Files.createDirectory(staging, java.nio.file.attribute.PosixFilePermissions.asFileAttribute(
                        java.nio.file.attribute.PosixFilePermissions.fromString("rwx------")));
            } else {
                Files.createDirectory(staging);
            }
        } catch (FileAlreadyExistsException e) {
            if (Folders.isPlain(staging)) return; // another upload just made it
            // A link or junction here would put every upload's bytes wherever it points.
            throw new IOException(staging + " is a link, a junction or a file, not a folder: remove it");
        }
        if (Names.windowsRules()) {
            try {
                java.nio.file.attribute.DosFileAttributeView dos =
                        Files.getFileAttributeView(staging, java.nio.file.attribute.DosFileAttributeView.class);
                if (dos != null) dos.setHidden(true);
            } catch (IOException | UnsupportedOperationException ignored) {
                // still a dot-folder, which the server never lists
            }
        }
    }

    private static final boolean POSIX = FileSystems.getDefault().supportedFileAttributeViews().contains("posix");

    /**
     * Writes a folder's entries to disk, so a name just made, moved or removed in it survives a
     * power cut once the request is answered (7.6 rule 7). Best effort: Java can flush a folder
     * on macOS and Linux, not on Windows, and on macOS a flush reaches the drive, not past the
     * drive's own cache. A failure here changes nothing already done, so it is not an error.
     */
    static void flushFolder(Path folder) {
        if (!POSIX || folder == null) return;
        try (FileChannel channel = FileChannel.open(folder, StandardOpenOption.READ)) {
            channel.force(true);
        } catch (IOException | RuntimeException ignored) {
            // the change stands; only its durability before the system's own flush is not assured
        }
    }

    /** A staging folder made before it was made private, and still the server's own, is made private. */
    private static void keepPrivate(Path staging) {
        if (!POSIX) return;
        try {
            var wanted = java.nio.file.attribute.PosixFilePermissions.fromString("rwx------");
            if (Files.getOwner(staging, NOFOLLOW_LINKS).getName().equals(System.getProperty("user.name"))
                    && !Files.getPosixFilePermissions(staging, NOFOLLOW_LINKS).equals(wanted)) {
                Files.setPosixFilePermissions(staging, wanted);
            }
        } catch (IOException | UnsupportedOperationException ignored) {
            // partial uploads are still checked one by one
        }
    }
    private static final boolean LINK_COUNTS = FileSystems.getDefault().supportedFileAttributeViews().contains("unix");

    /**
     * How many names the file at {@code path} has. Where the system can't say (Java on Windows),
     * 1. Where it can and the reading fails, more than 1: such a file is not trusted.
     */
    static int names(Path path) {
        if (!LINK_COUNTS) return 1;
        try {
            return (Integer) Files.getAttribute(path, "unix:nlink", NOFOLLOW_LINKS);
        } catch (IOException | RuntimeException e) {
            return Integer.MAX_VALUE;
        }
    }

    private final java.util.function.Supplier<Policy> policy;
    private final AuditLog audit;
    /** Share directories already created, swept and scanned. */
    private final Set<Path> prepared = ConcurrentHashMap.newKeySet();
    /** One lock per share directory: the quota check and the reservation are one step under it. */
    private final Map<Path, Object> quotaLocks = new ConcurrentHashMap<>();
    private final Map<Path, Object> prepareLocks = new ConcurrentHashMap<>();
    private final InetSocketAddress bind;
    private final Limits limits;
    private final Identity identity;
    private final AuthorizedKeys authorized;
    private final Throttle throttle;
    private final LongSupplier clockMillis;
    private final Consumer<String> log;
    private final java.util.concurrent.atomic.AtomicLong revocationChecks = new java.util.concurrent.atomic.AtomicLong();
    private final ExecutorService connections = Executors.newVirtualThreadPerTaskExecutor();
    /** Open connections per user, for the per-principal limit. */
    private final Map<String, AtomicInteger> openPerUser = new ConcurrentHashMap<>();
    /** Every connection past the handshake, so a revoked key's connections can be found and closed. */
    private final Set<Session> live = ConcurrentHashMap.newKeySet();
    private final AtomicLong connectionIds = new AtomicLong();
    /** Share and name of every upload in progress: a second one to the same name is BUSY. */
    private final Set<String> uploading = ConcurrentHashMap.newKeySet();
    /**
     * Staging file to the file it will replace, for uploads approved with OVERWRITE: such an
     * upload reserves only what it adds to the share (7.6 rule 2). Only ever lowers a
     * reservation that is itself read from disk, so an entry left behind counts for nothing.
     */
    private final Map<Path, Path> replacing = new ConcurrentHashMap<>();
    /** Hidden names already reported, so each is logged once and not on every listing. */
    private final Set<String> reportedHidden = ConcurrentHashMap.newKeySet();
    private final Set<Socket> sockets = ConcurrentHashMap.newKeySet();
    private volatile java.net.ServerSocket listener;
    private volatile Thread acceptThread;
    private volatile javax.net.ssl.SSLSocketFactory tls;

    /**
     * @param policy  who may use which share; asked again for every request
     * @param audit   where connections and operations are recorded, or null for no record
     */
    public FileServer(java.util.function.Supplier<Policy> policy, InetSocketAddress bind, Limits limits, Consumer<String> log,
                    Identity identity, Path authorized, LongSupplier clockMillis, AuditLog audit) {
        this(policy, bind, limits, log, identity, null, authorized, clockMillis, audit);
    }

    /** As above, with the client keys given once ({@link AuthorizedKeys#fixed}) and read from no file. */
    public FileServer(java.util.function.Supplier<Policy> policy, InetSocketAddress bind, Limits limits, Consumer<String> log,
                    Identity identity, AuthorizedKeys authorized, LongSupplier clockMillis, AuditLog audit) {
        this(policy, bind, limits, log, identity, authorized, null, clockMillis, audit);
    }

    private FileServer(java.util.function.Supplier<Policy> policy, InetSocketAddress bind, Limits limits, Consumer<String> log,
                     Identity identity, AuthorizedKeys given, Path authorized, LongSupplier clockMillis, AuditLog audit) {
        this.policy = policy;
        this.audit = audit;
        this.clockMillis = clockMillis;
        this.bind = bind;
        this.limits = limits;
        this.log = log;
        this.identity = identity;
        this.authorized = given != null ? given : new AuthorizedKeys(authorized, this::reportRefusedKeys);
        this.throttle = new Throttle(clockMillis, limits.maxPendingPerSource(), limits.maxPending());
    }

    /** Connections that have not yet finished the handshake and sent HELLO. */
    public int pendingConnections() {
        return throttle.pending();
    }

    /** The fingerprint clients will be shown the first time they connect. */
    public String fingerprint() {
        return identity.fingerprint();
    }

    /** Binds and starts accepting. Reports hidden names and clears stale partial uploads. */
    public synchronized void start() throws IOException {
        if (listener != null) return;
        Server.requireUtf8FileNames();
        for (Share share : policy.get().all()) prepare(share);
        Tls.initialize();
        tls = Tls.context(identity, new ClientKeys()).getSocketFactory();
        java.net.ServerSocket socket = new java.net.ServerSocket();
        try {
            socket.bind(bind);
        } catch (IOException e) {
            socket.close();
            throw e;
        }
        listener = socket;
        authorized.load(); // now, so a bad line is reported at start and not at the first connection
        acceptThread = Thread.ofPlatform().name("portus-accept").daemon(true).start(this::acceptLoop);
        Thread.ofPlatform().name("portus-revocation").daemon(true).start(this::watchAuthorizedKeys);
    }

    /**
     * Accepts a client whose key is on the authorized list, and no other. Called by the JDK's
     * TLS code during the handshake, before any protocol byte is read. The certificate is
     * only the carrier of the key: its names, dates and signature are not looked at, and TLS
     * itself proves the client holds the private key.
     */
    private final class ClientKeys extends X509ExtendedTrustManager {
        private void check(X509Certificate[] chain) throws CertificateException {
            if (chain == null || chain.length == 0) throw new CertificateException("the client presented no key");
            String fingerprint = Identity.fingerprint(chain[0].getPublicKey());
            try {
                if (!authorized.load().containsKey(fingerprint)) {
                    throw new CertificateException("key " + fingerprint + " is not authorized");
                }
            } catch (IOException e) {
                throw new CertificateException("the authorized keys could not be read: " + Failures.describe(e));
            }
        }

        @Override
        public void checkClientTrusted(X509Certificate[] chain, String authType, Socket socket) throws CertificateException {
            check(chain);
        }

        @Override
        public void checkClientTrusted(X509Certificate[] chain, String authType, SSLEngine engine) throws CertificateException {
            check(chain);
        }

        @Override
        public void checkClientTrusted(X509Certificate[] chain, String authType) throws CertificateException {
            check(chain);
        }

        @Override
        public void checkServerTrusted(X509Certificate[] chain, String authType, Socket socket) throws CertificateException {
            throw new CertificateException("this is a server");
        }

        @Override
        public void checkServerTrusted(X509Certificate[] chain, String authType, SSLEngine engine) throws CertificateException {
            throw new CertificateException("this is a server");
        }

        @Override
        public void checkServerTrusted(X509Certificate[] chain, String authType) throws CertificateException {
            throw new CertificateException("this is a server");
        }

        @Override
        public X509Certificate[] getAcceptedIssuers() {
            return new X509Certificate[0]; // no CA names are sent: any key may be offered, and is then checked
        }
    }

    /**
     * Closes the connections of keys that are no longer authorized. The list is re-read for
     * every new connection anyway; this is what reaches the ones already open. Polling, because
     * file-change notification takes seconds on macOS.
     */
    private void watchAuthorizedKeys() {
        while (!listener.isClosed()) {
            try {
                Thread.sleep(limits.revocationCheckMs());
                Map<String, String> now = authorized.load(); // also with nobody connected: a broken edit is reported when it is made
                for (Session session : live) {
                    if (!now.containsKey(session.fingerprint)) session.revoke();
                }
            } catch (InterruptedException e) {
                return;
            } catch (IOException | RuntimeException e) {
                log("could not re-read the authorized keys: " + Failures.describe(e));
            }
            revocationChecks.incrementAndGet();
        }
    }

    /**
     * A line of the authorized-keys file that is not a key authorizes nobody. Someone believes
     * they added that key, so it is said loudly and put on record, once per version of the file.
     */
    private void reportRefusedKeys(List<String> refused) {
        for (String line : refused) {
            log("ALERT: AUTHORIZED KEYS: " + line + ". THIS LINE AUTHORIZES NOBODY. The other lines are in effect.");
            audit("KEYS_REJECTED", null, null, null, line);
        }
    }

    public int port() {
        return listener.getLocalPort();
    }

    /**
     * How many times the authorized keys have been re-read for open connections. A check that
     * starts after a change sees it, so waiting for this to rise by two waits for one whole
     * check after the change, on any machine, however loaded.
     */
    public long revocationChecks() {
        return revocationChecks.get();
    }

    /** Connections that are past the TLS handshake and not yet finished. */
    public int openConnections() {
        return live.size();
    }

    private static final Set<String> CHANGES = Set.of("UPLOAD", "DELETE", "MKDIR", "RENAME");
    private final java.util.concurrent.atomic.AtomicLong changes = new java.util.concurrent.atomic.AtomicLong();

    /**
     * How many uploads, deletes, renames and new folders have been made, by anyone: rises when
     * a share's contents change, so a program showing one can list it again.
     */
    public long changesMade() {
        return changes.get();
    }

    /** The users with a connection open now, one entry per connection, in no order. */
    public List<String> connectedUsers() {
        List<String> users = new ArrayList<>();
        for (Session session : live) users.add(session.user);
        return users;
    }

    /** The users with a request in progress now (an upload, a download, a listing), one entry per connection. */
    public List<String> busyUsers() {
        List<String> users = new ArrayList<>();
        for (Session session : live) if (session.busy) users.add(session.user);
        return users;
    }

    /** Returns when the server has stopped accepting connections. */
    public void awaitClosed() throws InterruptedException {
        Thread accepting = acceptThread;
        if (accepting != null) accepting.join();
    }

    /**
     * Stops on purpose: accepts nothing new, gives the connections already open up to
     * {@code graceMs} to finish what they are doing, then closes whatever is left. Returns how
     * many connections were still open when the grace ran out (0 if all finished).
     */
    public int stop(long graceMs) throws InterruptedException {
        stopping = true;
        synchronized (this) {
            try {
                if (listener != null) listener.close();
            } catch (IOException ignored) {
            }
        }
        // A connection waiting for its next request has nothing to finish: it is closed now.
        // One in the middle of a request gets the grace; the client resumes a cut transfer.
        long end = System.nanoTime() + graceMs * 1_000_000;
        while (true) {
            for (Session session : live) {
                if (!session.busy && !session.stopped) {
                    session.stopped = true; // said once; the socket error that follows is not said again
                    session.note("closed: the server is stopping");
                    closeQuietly(session.raw);
                }
            }
            if (live.isEmpty() || System.nanoTime() >= end) break;
            Thread.sleep(20);
        }
        int cut = live.size();
        for (Session session : live) session.note("closed in the middle of a request: the server is stopping");
        close();
        return cut;
    }

    private volatile boolean stopping;

    @Override
    public synchronized void close() {
        try {
            if (listener != null) listener.close();
        } catch (IOException ignored) {
        }
        for (Socket socket : sockets) closeQuietly(socket);
        connections.shutdownNow();
    }

    private void acceptLoop() {
        while (!listener.isClosed()) {
            try {
                // A plain TCP connection: nothing of TLS exists for it until it has been admitted.
                // It is also kept for closing: closing the TLS socket on top of it waits for a
                // blocked write to finish, and a peer that stops reading must not be able to
                // hold a connection open that way.
                Socket socket = listener.accept();
                String source = Throttle.sourceOf(socket.getInetAddress());
                Throttle.Admission admission = throttle.admit(source);
                if (admission != Throttle.Admission.ADMITTED) {
                    // Refused before any TLS work is done for it.
                    if (admission == Throttle.Admission.TOO_MANY_PENDING) {
                        log("closed a connection from " + source + ": too many connections that have not yet identified themselves");
                    } else if (throttle.shouldLogBan(source)) {
                        log("refusing connections from " + source + " while it is banned");
                    }
                    closeQuietly(socket);
                    continue;
                }
                long id = connectionIds.incrementAndGet();
                socket.setTcpNoDelay(true); // small answers must not wait for the client's delayed ACK
                sockets.add(socket);
                connections.submit(() -> {
                    AtomicBoolean pending = new AtomicBoolean(true);
                    Runnable identified = () -> {
                        if (pending.getAndSet(false)) throttle.release(source);
                    };
                    try {
                        handshakeAndServe(socket, id, source, identified);
                    } finally {
                        identified.run();
                        sockets.remove(socket);
                        closeQuietly(socket);
                    }
                });
            } catch (IOException | RuntimeException e) {
                if (listener.isClosed()) return;
                log("failed to accept a connection: " + Failures.describe(e));
            }
        }
    }

    private void handshakeAndServe(Socket raw, long id, String source, Runnable identified) {
        String user;
        String fingerprint;
        SSLSocket socket;
        byte[] first = new byte[FirstBytes.SHOWN];
        int firstCount = 0;
        try {
            raw.setSoTimeout((int) limits.handshakeMs()); // bounds each read of the handshake
            Thread watchdog = Thread.ofVirtual().start(() -> { // and this bounds the whole of it
                try {
                    Thread.sleep(limits.handshakeMs());
                    closeQuietly(raw);
                } catch (InterruptedException done) {
                    // the handshake finished in time
                }
            });
            try {
                // The first few bytes are read here, so a failed handshake can say what was sent,
                // and handed back to TLS as already read.
                firstCount = Math.max(0, raw.getInputStream().read(first, 0, first.length));
                socket = (SSLSocket) tls.createSocket(raw, new java.io.ByteArrayInputStream(first, 0, firstCount), true);
                socket.setUseClientMode(false);
                socket.setSSLParameters(Tls.parameters(socket.getSSLParameters()));
                socket.setNeedClientAuth(true); // after setSSLParameters, which would otherwise reset it
                socket.startHandshake();
            } finally {
                watchdog.interrupt();
            }
            Tls.requireNegotiated(socket);
            fingerprint = Identity.fingerprint(socket.getSession().getPeerCertificates()[0].getPublicKey());
            user = authorized.load().get(fingerprint);
            if (user == null) throw new IOException("key " + fingerprint + " is not authorized");
            socket.getSession().invalidate(); // nothing of this session may be reused
        } catch (IOException | RuntimeException e) {
            long ban = throttle.failed(source);
            String sent = FirstBytes.describe(first, firstCount);
            log("[#" + id + "] handshake with " + source + " failed: " + Failures.describe(e)
                    + (sent != null ? "; " + sent : "")
                    + (ban > 0 ? "; " + source + " is banned for " + ban / 1000 + " s" : ""));
            audit("AUTH_FAILED", null, null, String.valueOf(raw.getRemoteSocketAddress()),
                    Failures.describe(e) + (ban > 0 ? "; banned for " + ban / 1000 + " s" : ""));
            return;
        }
        Session session = new Session(socket, raw, id, user, fingerprint, identified);
        live.add(session);
        try {
            session.run();
        } finally {
            live.remove(session);
        }
    }

    private void log(String line) {
        log.accept(SafeText.oneLine(line));
    }

    private static String quote(String peerText) {
        return "\"" + SafeText.escape(peerText).replace("\"", "\\\"") + "\"";
    }

    // ------------------------------------------------------------------ one connection

    /** A request that is refused without ending the connection. */
    private static final class Refused extends Exception {
        final ErrorCode error;

        Refused(ErrorCode error, String reason) {
            super(reason);
            this.error = error;
        }
    }

    private final class Session {
        private final Socket socket;
        /** The TCP connection under the TLS one: closing it ends the connection at once, whatever is blocked. */
        private final Socket raw;
        private final long id;
        /** Who this is: the user the authorized-keys file gives for the key the handshake proved. */
        private final String user;
        final String fingerprint;
        private final Runnable identified;
        private final ReentrantLock writing = new ReentrantLock();
        private InputStream in;
        private OutputStream out;
        private boolean counted;
        private volatile boolean revoked;
        /** In the handshake or in a request; false while waiting for the next request. */
        private volatile boolean busy = true;
        /** Closed by {@link #stop}, which has said so. */
        private volatile boolean stopped;

        Session(Socket socket, Socket raw, long id, String user, String fingerprint, Runnable identified) {
            this.socket = socket;
            this.raw = raw;
            this.id = id;
            this.user = user;
            this.fingerprint = fingerprint;
            this.identified = identified;
        }

        /** The key was removed from the authorized list: say so if that is possible right now, and close. */
        void revoke() {
            revoked = true;
            note("ERROR ACCESS_REVOKED (fatal): key " + fingerprint + " is no longer authorized");
            try {
                // A frame must not be cut into another, so the frame lock is needed; but a
                // connection blocked in a write must not delay the close either.
                if (writing.tryLock(200, java.util.concurrent.TimeUnit.MILLISECONDS)) {
                    try {
                        Frames.write(out, FrameType.ERROR, new ErrorMessage(ErrorCode.ACCESS_REVOKED.code, true).encode());
                    } finally {
                        writing.unlock();
                    }
                }
            } catch (IOException | InterruptedException | RuntimeException ignored) {
                // closing is what matters
            }
            closeQuietly(raw);
        }

        void run() {
            try (socket) {
                in = socket.getInputStream();
                out = socket.getOutputStream();
                note("connected: user " + user + ", key " + fingerprint);
                try {
                    if (!hello()) return;
                    while (request()) {
                        // one request at a time, until the client closes
                    }
                } catch (ProtocolException e) {
                    fatal(e.error, e.getMessage());
                } catch (SocketTimeoutException e) {
                    fatal(ErrorCode.TIMEOUT, e.getMessage());
                } catch (EOFException e) {
                    if (!revoked && !stopped) note("closed: " + e.getMessage());
                } catch (IOException e) {
                    if (!revoked && !stopped) note("closed: " + Failures.describe(e));
                } catch (RuntimeException e) {
                    fatal(ErrorCode.INTERNAL_ERROR, e.toString());
                }
            } catch (IOException ignored) {
                // closing
            } finally {
                if (counted) openPerUser.get(user).decrementAndGet();
            }
        }

        /**
         * Puts a change on record before it is made. If the record can't be written the change
         * is refused: nothing may alter a share unrecorded, and someone with a key must not be
         * able to act unseen by filling the disk the log is on. Reads are not held to this.
         */
        private void recordBeforeChanging(String what) throws Refused {
            log("[#" + id + " " + user + "] BEGIN " + what);
            if (!audit("BEGIN", user, fingerprint, String.valueOf(raw.getRemoteSocketAddress()), what)) {
                throw new Refused(ErrorCode.STORAGE_ERROR, "the audit log can't be written, so nothing may be changed: " + what);
            }
        }

        /** One line in the server log and one entry in the audit log. */
        private void note(String what) {
            log("[#" + id + " " + user + "] " + what);
            int end = 0;
            while (end < what.length() && (Character.isUpperCase(what.charAt(end)) || what.charAt(end) == '_')) end++;
            String event = end > 0 ? what.substring(0, end) : what.startsWith("connected") ? "CONNECT" : "DISCONNECT";
            audit(event, user, fingerprint, String.valueOf(raw.getRemoteSocketAddress()), what);
            if (CHANGES.contains(event) && !what.contains(": interrupted")) changes.incrementAndGet();
        }

        // -------------------------------------------------------------- reading with deadlines

        /**
         * Reads exactly {@code length} bytes, all of which must arrive within {@code withinMs} of
         * now. A per-read timeout alone would let a peer hold the connection by sending one byte
         * just before each timeout.
         */
        private void readFully(byte[] into, int offset, int length, long withinMs, String what) throws IOException {
            long deadline = System.nanoTime() + withinMs * 1_000_000L;
            int done = 0;
            while (done < length) {
                long leftMs = (deadline - System.nanoTime()) / 1_000_000L;
                if (leftMs <= 0) throw new SocketTimeoutException(what + " not complete within " + withinMs + " ms");
                socket.setSoTimeout((int) Math.max(1, Math.min(leftMs, Integer.MAX_VALUE)));
                int n;
                try {
                    n = in.read(into, offset + done, length - done);
                } catch (SocketTimeoutException e) {
                    throw new SocketTimeoutException(what + " not complete within " + withinMs + " ms");
                }
                if (n < 0) throw new EOFException("the connection ended in the middle of " + what);
                done += n;
            }
        }

        /**
         * The next frame header, or null if the client closed between frames. The first byte may
         * take up to {@code waitMs}; once it has arrived the rest of the header has the frame
         * timeout.
         */
        private Frames.Header header(long waitMs, String waitingFor) throws IOException {
            byte[] header = new byte[Frames.HEADER_BYTES];
            socket.setSoTimeout((int) Math.max(1, Math.min(waitMs, Integer.MAX_VALUE)));
            int first;
            try {
                first = in.read(header, 0, 1);
            } catch (SocketTimeoutException e) {
                throw new SocketTimeoutException("no " + waitingFor + " within " + waitMs + " ms");
            }
            if (first < 0) return null;
            readFully(header, 1, Frames.HEADER_BYTES - 1, limits.frameMs(), "a frame header");
            return Frames.parseHeader(header);
        }

        private byte[] payload(Frames.Header header) throws IOException {
            byte[] payload = new byte[header.length()];
            readFully(payload, 0, payload.length, limits.frameMs(), "a " + header.type() + " frame");
            return payload;
        }

        private void send(FrameType type, byte[] payload) throws IOException {
            writing.lock();
            try {
                Frames.write(out, type, payload);
            } finally {
                writing.unlock();
            }
        }

        // -------------------------------------------------------------- handshake

        /** Section 6.1. Anything that isn't a HELLO gets no answer at all. */
        private boolean hello() throws IOException {
            byte[] header = new byte[Frames.HEADER_BYTES];
            Hello hello;
            try {
                socket.setSoTimeout((int) limits.helloMs());
                int first = in.read(header, 0, 1);
                if (first < 0) return false;
                readFully(header, 1, Frames.HEADER_BYTES - 1, limits.helloMs(), "HELLO");
                long length = ByteBuffer.wrap(header, 1, 4).getInt() & 0xFFFFFFFFL;
                if ((header[0] & 0xFF) != FrameType.HELLO.code) {
                    throw new NotPortusException(String.format("first byte 0x%02X is not HELLO", header[0] & 0xFF));
                }
                if (length < 8 || length > Frames.MAX_PAYLOAD) throw new NotPortusException("HELLO with length " + length);
                // The magic is checked before the rest is read: a peer that isn't Portus gets to send 9 bytes.
                byte[] payload = new byte[(int) length];
                readFully(payload, 0, 4, limits.helloMs(), "HELLO");
                if (!Arrays.equals(payload, 0, 4, Messages.MAGIC, 0, 4)) throw new NotPortusException("wrong magic number");
                readFully(payload, 4, payload.length - 4, limits.helloMs(), "HELLO");
                hello = Hello.parse(payload);
            } catch (NotPortusException | SocketTimeoutException e) {
                note("closed without answering: not a Portus HELLO (" + e.getMessage() + ")");
                return false;
            }
            if (hello.minVersion() > Messages.VERSION || hello.maxVersion() < Messages.VERSION) {
                throw new ProtocolException(ErrorCode.UNSUPPORTED_VERSION, "the client speaks versions "
                        + hello.minVersion() + " to " + hello.maxVersion() + "; this server speaks " + Messages.VERSION);
            }
            identified.run(); // a valid HELLO after a valid handshake: no longer an unknown peer
            AtomicInteger open = openPerUser.computeIfAbsent(user, u -> new AtomicInteger());
            if (open.incrementAndGet() > limits.maxConnections()) {
                open.decrementAndGet();
                throw new ProtocolException(ErrorCode.TOO_MANY_CONNECTIONS,
                        user + " is already at the limit of " + limits.maxConnections() + " connections");
            }
            counted = true;
            send(FrameType.HELLO_OK, new HelloOk(Messages.VERSION, limits.maxNameBytes(), limits.idleSeconds(),
                    limits.maxFileSize()).encode());
            return true;
        }

        // -------------------------------------------------------------- READY

        /** Reads and answers one request. False once the client has closed cleanly. */
        private boolean request() throws IOException {
            busy = false;
            if (stopping) return false; // a stop that came while the last request was being answered
            Frames.Header header = header(limits.idleSeconds() * 1000L, "request");
            if (header == null) {
                note("closed by the client");
                return false;
            }
            busy = true;
            switch (header.type()) {
                case PING, LIST_SHARES, LIST, DELETE, RENAME, MKDIR, DOWNLOAD, UPLOAD -> {
                }
                default -> throw new ProtocolException(ErrorCode.UNEXPECTED_FRAME,
                        header.type() + " is not a request a client may send here");
            }
            byte[] payload = payload(header);
            try {
                switch (header.type()) {
                    case PING -> {
                        Messages.requireEmpty(FrameType.PING, payload);
                        send(FrameType.PONG, new byte[0]);
                    }
                    case LIST_SHARES -> {
                        Messages.requireEmpty(FrameType.LIST_SHARES, payload);
                        listShares();
                    }
                    case LIST -> list(ListRequest.parse(payload));
                    case DELETE -> delete(Delete.parse(payload));
                    case RENAME -> rename(Rename.parse(payload));
                    case MKDIR -> mkdir(Messages.Mkdir.parse(payload));
                    case DOWNLOAD -> download(Download.parse(payload));
                    case UPLOAD -> upload(Upload.parse(payload));
                    default -> throw new IllegalStateException();
                }
            } catch (Refused e) {
                note("ERROR " + e.error + ": " + header.type() + " refused: " + e.getMessage());
                send(FrameType.ERROR, new ErrorMessage(e.error.code, false).encode());
            }
            return true;
        }

        /** Sends a fatal ERROR if the peer can still be reached, logs why, and ends the connection. */
        private void fatal(ErrorCode error, String reason) {
            note("ERROR " + error + " (fatal): " + reason);
            try {
                send(FrameType.ERROR, new ErrorMessage(error.code, true).encode());
                // Unread bytes at close would turn it into a reset and could discard the ERROR
                // frame before the client reads it; read and drop a bounded amount first.
                socket.shutdownOutput();
                socket.setSoTimeout(1_000);
                byte[] sink = new byte[8192];
                long deadline = System.nanoTime() + 1_000_000_000L;
                for (int drained = 0; drained < 1024 * 1024 && System.nanoTime() < deadline; ) {
                    int n = in.read(sink);
                    if (n < 0) break;
                    drained += n;
                }
            } catch (IOException ignored) {
                // the peer is already gone
            }
        }

        // -------------------------------------------------------------- the checks every request shares

        private Share share(String name, boolean toWrite) throws Refused {
            // One lookup, one answer, for "no such share" and "not granted to this user": the
            // two cases take the same path here and are the same bytes on the wire, so share
            // names can't be probed. Asked per request: a grant removed applies at once.
            Share share = policy.get().lookup(user, name);
            if (share == null) throw new Refused(ErrorCode.ACCESS_DENIED, "no share " + quote(name) + " for user " + user);
            if (toWrite && !share.writable()) throw new Refused(ErrorCode.READ_ONLY, "share " + quote(name) + " is read-only for " + user);
            try {
                prepare(share);
            } catch (IOException e) {
                throw new Refused(ErrorCode.STORAGE_ERROR, "share " + quote(name) + " can't be used: " + Failures.describe(e));
            }
            return share;
        }

        /**
         * A path checked by section 5.2 and followed one segment at a time from the share's
         * folder (rule 10): every segment but the last has to be a folder this protocol shows,
         * a directory itself and not a link to one, under a valid name. {@code target} is where
         * the last segment is or would be; it is null when the folder that would hold it does
         * not exist. Nothing is followed and nothing is created here.
         */
        private Located locate(Share share, String received) throws Refused {
            String path = Names.normalize(received);
            String why = Names.whyInvalidPathHere(path, limits.maxNameBytes());
            if (why != null) throw new Refused(ErrorCode.INVALID_NAME, quote(received) + ": " + why);
            return new Located(path, follow(share, path));
        }

        /** Where {@code path} (valid, normalized) is in the share, or null if its folder doesn't exist. */
        private Path follow(Share share, String path) {
            Path folder = share.root();
            List<String> segments = Names.segments(path);
            for (int i = 0; i < segments.size() - 1; i++) {
                Path next = folder.resolve(segments.get(i));
                if (!isFolder(next)) return null;
                folder = next;
            }
            return folder.resolve(segments.get(segments.size() - 1));
        }

        /**
         * A folder this protocol shows: a directory itself (a link to one, or a Windows junction,
         * is not: {@link Folders}), under a valid name.
         */
        private boolean isFolder(Path path) {
            BasicFileAttributes attributes = attributesOf(path);
            return attributes != null && Folders.isPlain(attributes) && !hidden(path);
        }

        /**
         * A file this protocol shows: a regular file itself, under a valid name, and with no other
         * name unless {@code share} serves hard links.
         */
        private BasicFileAttributes shownFile(Share share, Path path) {
            BasicFileAttributes attributes = regularFile(path);
            return attributes == null || hidden(path) || linked(share, path) ? null : attributes;
        }

        /** A regular file with another name, in a share that doesn't serve such files. */
        private boolean linked(Share share, Path path) {
            return !share.hardLinks() && names(path) > 1;
        }

        private String takenByLinked(String received) {
            return quote(received) + " is taken by a file with another name (a hard link), which this share does not serve";
        }

        /**
         * True if what is stored at {@code path} is there under a name this protocol does not
         * show (5.1 rule 11) and was reached only because the filesystem takes the name asked
         * for and the name stored for the same one: a name in another normalization form on
         * macOS, for instance. Such a file does not exist for a request, whatever its spelling.
         * A stored name that differs only in case is a valid name, and is left to the filesystem.
         */
        private boolean hidden(Path path) {
            String asked = path.getFileName().toString();
            String stored = storedName(path);
            if (stored == null || stored.equals(asked)) return false;
            return !Names.normalize(stored).equals(stored) || Names.whyInvalid(stored, limits.maxNameBytes()) != null;
        }

        private Refused notFound(String received) {
            return new Refused(ErrorCode.NOT_FOUND, "nothing at " + quote(received) + " in this share, or its folder doesn't exist");
        }

        private String takenByHidden(String received) {
            return quote(received) + " is taken by a file stored under a name this protocol does not show";
        }

        // -------------------------------------------------------------- LIST_SHARES, LIST

        private void listShares() throws IOException {
            List<ShareEntry> entries = new ArrayList<>();
            for (Share share : policy.get().sharesOf(user)) {
                prepare(share);
                entries.add(new ShareEntry(Names.normalize(share.name()),
                        share.writable() ? Messages.ACCESS_READ_WRITE : Messages.ACCESS_READ_ONLY, share.capacity(), usage(share, Set.of())));
            }
            note("LIST_SHARES: " + entries.size() + " shares");
            send(FrameType.SHARES, new Shares(entries).encode());
        }

        private void list(ListRequest request) throws IOException, Refused {
            Share share = share(request.share(), false);
            Path folder = share.root();
            String folderPath = Names.normalize(request.folder());
            if (!folderPath.isEmpty()) {
                Located at = locate(share, request.folder());
                if (at.target() == null || !isFolder(at.target())) throw notFound(request.folder());
                folder = at.target();
            }
            String after = Names.normalize(request.after());
            List<FileEntry> page = new ArrayList<>();
            int bytes = ListPage.FIXED_BYTES;
            boolean more = false;
            for (String name : scan(share, folder, folderPath)) {
                if (!after.isEmpty() && Names.compare(name, after) <= 0) continue;
                BasicFileAttributes attributes = attributesOf(folder.resolve(name));
                if (attributes == null || !(attributes.isRegularFile() || Folders.isPlain(attributes))) {
                    continue; // a link, a junction, something else, or gone since the scan
                }
                if (attributes.isRegularFile() && linked(share, folder.resolve(name))) {
                    if (reportedHidden.add(share.name() + "\0" + Names.join(folderPath, name))) {
                        log("hidden in share " + quote(share.name()) + ": " + quote(Names.join(folderPath, name))
                                + ": the file has another name (a hard link); add \"hard-links " + share.name()
                                + " allow\" to serve such files");
                    }
                    continue;
                }
                boolean isFolder = Folders.isPlain(attributes);
                FileEntry entry = new FileEntry(name, isFolder, isFolder ? 0 : attributes.size(),
                        attributes.lastModifiedTime().toMillis());
                boolean full = (request.limit() != 0 && page.size() == request.limit())
                        || bytes + entry.encodedLength() > Frames.MAX_PAYLOAD || page.size() == 0xFFFF;
                if (full) {
                    more = true;
                    break;
                }
                page.add(entry);
                bytes += entry.encodedLength();
            }
            note("LIST " + quote(share.name()) + (folderPath.isEmpty() ? "" : " folder " + quote(folderPath))
                    + " after " + quote(request.after()) + ": " + page.size() + " entries");
            send(FrameType.LIST_PAGE, new ListPage(more, page).encode());
        }

        // -------------------------------------------------------------- DELETE, RENAME

        private void delete(Delete request) throws IOException, Refused {
            Share share = share(request.share(), true);
            Located at = locate(share, request.name());
            Path target = at.target();
            if (target == null) throw notFound(request.name());
            if (shownFile(share, target) != null) {
                recordBeforeChanging("DELETE " + quote(at.path()) + " in " + quote(share.name()));
                try {
                    Files.delete(target);
                } catch (NoSuchFileException e) {
                    throw notFound(request.name());
                } catch (IOException e) {
                    throw new Refused(ErrorCode.STORAGE_ERROR, "couldn't delete " + quote(request.name()) + ": " + Failures.describe(e));
                }
                flushFolder(target.getParent());
                note("DELETE " + quote(at.path()) + " in " + quote(share.name()));
            } else if (isFolder(target)) {
                deleteFolder(share, at, request.recursive());
                flushFolder(target.getParent());
            } else {
                throw notFound(request.name());
            }
            send(FrameType.OK, new byte[0]);
        }

        /**
         * Deletes a folder (7.4, DELETE rules 2 and 3). With something in it, only with
         * RECURSIVE, and then everything in it goes, links removed and never followed. The
         * count of files and bytes is in the audit record, made before anything is deleted.
         */
        private void deleteFolder(Share share, Located at, boolean recursive) throws Refused {
            Path folder = at.target();
            boolean empty;
            try (DirectoryStream<Path> entries = Files.newDirectoryStream(folder)) {
                empty = !entries.iterator().hasNext();
            } catch (IOException e) {
                throw new Refused(ErrorCode.STORAGE_ERROR, "couldn't read " + quote(at.path()) + ": " + Failures.describe(e));
            }
            if (!empty && !recursive) {
                throw new Refused(ErrorCode.FOLDER_NOT_EMPTY, quote(at.path()) + " has something in it and RECURSIVE is not set");
            }
            long[] counted = {0, 0};
            if (!empty) {
                try {
                    Files.walkFileTree(folder, new SimpleFileVisitor<>() {
                        @Override
                        public FileVisitResult preVisitDirectory(Path dir, BasicFileAttributes attributes) {
                            // A junction is a directory to the walker: not entered, nothing behind it counted.
                            return dir.equals(folder) || Folders.isPlain(attributes) ? FileVisitResult.CONTINUE : FileVisitResult.SKIP_SUBTREE;
                        }

                        @Override
                        public FileVisitResult visitFile(Path file, BasicFileAttributes attributes) {
                            if (attributes.isRegularFile()) {
                                counted[0]++;
                                counted[1] += attributes.size();
                            }
                            return FileVisitResult.CONTINUE;
                        }
                    });
                } catch (IOException e) {
                    throw new Refused(ErrorCode.STORAGE_ERROR, "couldn't read " + quote(at.path()) + ": " + Failures.describe(e));
                }
            }
            recordBeforeChanging("DELETE folder " + quote(at.path()) + " in " + quote(share.name())
                    + (empty ? " (empty)" : " with everything in it: " + counted[0] + " files, " + counted[1] + " bytes"));
            try {
                // Not following links (no FOLLOW_LINKS): a link is visited as a file and removed. A
                // junction is a directory to the walker, so it is removed here, never entered:
                // deleting it removes the junction only, not what it points to.
                Files.walkFileTree(folder, new SimpleFileVisitor<>() {
                    @Override
                    public FileVisitResult preVisitDirectory(Path dir, BasicFileAttributes attributes) throws IOException {
                        if (dir.equals(folder) || Folders.isPlain(attributes)) return FileVisitResult.CONTINUE;
                        Files.delete(dir);
                        return FileVisitResult.SKIP_SUBTREE;
                    }

                    @Override
                    public FileVisitResult visitFile(Path file, BasicFileAttributes attributes) throws IOException {
                        Files.delete(file);
                        return FileVisitResult.CONTINUE;
                    }

                    @Override
                    public FileVisitResult postVisitDirectory(Path dir, IOException failed) throws IOException {
                        if (failed != null) throw failed;
                        Files.delete(dir);
                        return FileVisitResult.CONTINUE;
                    }
                });
            } catch (NoSuchFileException e) {
                throw notFound(at.path());
            } catch (IOException e) {
                throw new Refused(ErrorCode.STORAGE_ERROR, "deleting " + quote(at.path()) + " stopped partway; what was deleted stays deleted: "
                        + Failures.describe(e));
            }
            note("DELETE folder " + quote(at.path()) + " in " + quote(share.name()) + ": " + counted[0] + " files, " + counted[1] + " bytes");
        }

        // -------------------------------------------------------------- MKDIR

        private void mkdir(Messages.Mkdir request) throws IOException, Refused {
            Share share = share(request.share(), true);
            Located at = locate(share, request.path());
            Path target = at.target();
            if (target == null) throw notFound(request.path());
            if (attributesOf(target) != null) {
                if (shownFile(share, target) != null || isFolder(target)) {
                    throw new Refused(ErrorCode.ALREADY_EXISTS, quote(request.path()) + " exists");
                }
                throw new Refused(ErrorCode.NAME_UNAVAILABLE, quote(request.path()) + " is taken by something this protocol does not show");
            }
            recordBeforeChanging("MKDIR " + quote(at.path()) + " in " + quote(share.name()));
            try {
                Files.createDirectory(target);
            } catch (FileAlreadyExistsException e) {
                throw new Refused(ErrorCode.ALREADY_EXISTS, quote(request.path()) + " was made meanwhile");
            } catch (NoSuchFileException e) {
                throw notFound(request.path());
            } catch (IOException e) {
                throw new Refused(ErrorCode.STORAGE_ERROR, "couldn't make " + quote(request.path()) + ": " + Failures.describe(e));
            }
            flushFolder(target.getParent());
            note("MKDIR " + quote(at.path()) + " in " + quote(share.name()));
            send(FrameType.OK, new byte[0]);
        }

        private void rename(Rename request) throws IOException, Refused {
            Share share = share(request.share(), true);
            Located fromAt = locate(share, request.from());
            Located toAt = locate(share, request.to());
            Path from = fromAt.target();
            Path to = toAt.target();
            String fromName = fromAt.path();
            String toName = toAt.path();
            // 7.4, RENAME rule 1: what is moved exists, and so does the folder it goes into.
            if (from == null) throw notFound(request.from());
            boolean fromIsFolder = isFolder(from);
            if (!fromIsFolder && shownFile(share, from) == null) throw notFound(request.from());
            if (to == null) throw notFound(request.to());
            // Rule 2: a folder never goes into itself, as the filesystem sees it (case, for instance).
            if (fromIsFolder) {
                for (Path p = to.getParent(); p != null && !p.equals(share.root()); p = p.getParent()) {
                    if (Files.isSameFile(p, from)) {
                        throw new Refused(ErrorCode.INVALID_MOVE, quote(request.to()) + " is inside the folder " + quote(request.from()));
                    }
                }
            }
            boolean toExists = attributesOf(to) != null;
            boolean same = toExists && Files.isSameFile(from, to);
            // Rule 3: a folder, or something not shown, is never the target, unless it is what is renamed.
            if (toExists && !same && shownFile(share, to) == null) { // a folder, a link, something else, or hidden
                throw new Refused(ErrorCode.NAME_UNAVAILABLE, isFolder(to) ? quote(request.to()) + " is a folder"
                        : quote(request.to()) + " is taken by something this protocol does not show");
            }
            // Rule 4: OVERWRITE replaces a file with a file, and nothing replaces a folder.
            if (toExists && !same && (!request.overwrite() || fromIsFolder)) {
                throw new Refused(ErrorCode.ALREADY_EXISTS, quote(request.to()) + " exists"
                        + (fromIsFolder ? " and a folder never replaces anything" : " and OVERWRITE is not set"));
            }
            recordBeforeChanging("RENAME " + quote(fromName) + " to " + quote(toName) + " in " + quote(share.name()));
            try {
                synchronized (quotaLocks.computeIfAbsent(share.root(), r -> new Object())) { // see the upload's commit
                    if (fromIsFolder) {
                        // One rename of the directory: atomic, everything in it goes with it.
                        if (!same || !fromName.equals(toName)) Files.move(from, to, ATOMIC_MOVE);
                    } else {
                        renameLocked(request, from, to, fromName, toName, toExists);
                    }
                }
            } catch (FileAlreadyExistsException e) {
                throw new Refused(ErrorCode.ALREADY_EXISTS, quote(request.to()) + " was created meanwhile and OVERWRITE is not set");
            } catch (NoSuchFileException e) {
                throw notFound(request.from());
            } catch (IOException e) {
                throw new Refused(ErrorCode.STORAGE_ERROR, "couldn't rename: " + Failures.describe(e)
                        + (WINDOWS && e instanceof FileSystemException ? "; " + IN_USE_MAYBE : ""));
            }
            flushFolder(to.getParent());
            if (!from.getParent().equals(to.getParent())) flushFolder(from.getParent());
            note("RENAME " + quote(request.from()) + " to " + quote(request.to()) + " in " + quote(share.name()));
            send(FrameType.OK, new byte[0]);
        }

        private void renameLocked(Rename request, Path from, Path to, String fromName, String toName, boolean toExists)
                throws IOException, Refused {
            {
                boolean sameFile = fromName.equals(toName) || (toExists && Files.isSameFile(from, to));
                if (sameFile) {
                    // Renaming a file to itself changes nothing, except that on a filesystem that
                    // ignores case this is how the spelling of a name is changed.
                    if (!fromName.equals(toName)) Files.move(from, to, ATOMIC_MOVE);
                } else if (request.overwrite()) {
                    Files.move(from, to, ATOMIC_MOVE, REPLACE_EXISTING);
                } else {
                    if (toExists) throw new Refused(ErrorCode.ALREADY_EXISTS, quote(request.to()) + " exists and OVERWRITE is not set");
                    placeWithoutReplacing(from, to);
                }
            }
        }

        // -------------------------------------------------------------- DOWNLOAD

        private void download(Download request) throws IOException, Refused {
            Share share = share(request.share(), false);
            Path source = locate(share, request.name()).target();
            BasicFileAttributes attributes = source == null ? null : shownFile(share, source);
            if (attributes == null) throw notFound(request.name()); // a folder too: 7.5, rule 1
            FileChannel file;
            try {
                // Opened once and never by name again: whatever happens to the name while the
                // download runs (a rename over it, a delete), every byte sent and digested
                // comes from this one file. NOFOLLOW_LINKS: a link swapped in is not followed.
                file = FileChannel.open(source, StandardOpenOption.READ, NOFOLLOW_LINKS);
            } catch (NoSuchFileException e) {
                throw notFound(request.name());
            } catch (IOException e) {
                throw new Refused(ErrorCode.NOT_FOUND, quote(request.name()) + " can't be opened as a file: " + Failures.describe(e));
            }
            // What was opened is what was checked: not another file, or another name, put there meanwhile.
            BasicFileAttributes opened = shownFile(share, source);
            if (opened == null || !java.util.Objects.equals(opened.fileKey(), attributes.fileKey())) {
                file.close();
                throw notFound(request.name());
            }
            try (file) {
                long size = file.size();
                if (request.offset() > size) {
                    throw new Refused(ErrorCode.INVALID_OFFSET, "offset " + request.offset() + " is past the end (" + size + ")");
                }
                send(FrameType.DOWNLOAD_OK, new DownloadOk(size, opened.lastModifiedTime().toMillis()).encode());
                // From here the client is reading DATA, so any failure has to end the connection.
                MessageDigest digest = sha256();
                ByteBuffer buffer = ByteBuffer.allocate(Frames.MAX_PAYLOAD);
                long started = System.nanoTime();
                try (Stall stall = new Stall(raw, limits.stallMs())) {
                    for (long position = 0; position < size; ) {
                        buffer.clear();
                        buffer.limit((int) Math.min(buffer.capacity(), size - position));
                        int n = file.read(buffer, position);
                        if (n <= 0) {
                            throw new ProtocolException(ErrorCode.STORAGE_ERROR,
                                    quote(request.name()) + " ended at " + position + " of " + size + " bytes");
                        }
                        digest.update(buffer.array(), 0, n);
                        long end = position + n;
                        if (end > request.offset()) {
                            int skip = (int) Math.max(0, request.offset() - position);
                            send(FrameType.DATA, Arrays.copyOfRange(buffer.array(), skip, n));
                            stall.progress();
                            requireRate(started, end - request.offset(), "download");
                        }
                        position = end;
                    }
                    if (writtenInPlace(file, source, opened, size)) {
                        throw new ProtocolException(ErrorCode.STORAGE_ERROR, quote(request.name())
                                + " was written into by another program while it was sent, so the bytes may mix two versions");
                    }
                    send(FrameType.END, new End(digest.digest()).encode());
                } catch (ProtocolException | SocketTimeoutException e) {
                    throw e;
                } catch (IOException e) {
                    throw new IOException("download of " + quote(request.name()) + " stopped: "
                            + Failures.describe(e) + " (no progress for " + limits.stallMs() + " ms closes it)");
                }
                note("DOWNLOAD " + quote(request.name()) + " from " + quote(share.name()) + ": sent "
                        + (size - request.offset()) + " of " + size + " bytes");
            }
        }

        /**
         * True if the open file was changed in place while it was read (7.5 rule 3): its size is
         * not what was announced, or the name still leads to it and its time has moved. A file
         * replaced or removed by name is not changed: the open one is a version of its own.
         * Without a file key (Windows), the name still leads to the open file: Windows replaces
         * and frees no name while the file under it is open.
         */
        private static boolean writtenInPlace(FileChannel file, Path source, BasicFileAttributes opened, long size) throws IOException {
            if (file.size() != size) return true;
            BasicFileAttributes now = attributesOf(source);
            boolean same = now != null && (opened.fileKey() == null || opened.fileKey().equals(now.fileKey()));
            return same && !now.lastModifiedTime().equals(opened.lastModifiedTime());
        }

        /** A transfer slower on average than the minimum rate is cut off, once it has had a fair start. */
        private void requireRate(long startedNanos, long bytes, String what) throws SocketTimeoutException {
            long elapsedMs = (System.nanoTime() - startedNanos) / 1_000_000L;
            if (elapsedMs < limits.minTransferMs()) return;
            if (bytes * 1000L / Math.max(1, elapsedMs) < limits.minBytesPerSecond()) {
                throw new SocketTimeoutException(what + " slower on average than " + limits.minBytesPerSecond() / 1024 + " KiB/s");
            }
        }

        // -------------------------------------------------------------- UPLOAD

        private void upload(Upload request) throws IOException, Refused {
            Share share = share(request.share(), true);
            Located at = locate(share, request.name());
            String name = at.path();
            if (request.size() > limits.maxFileSize()) {
                throw new Refused(ErrorCode.FILE_TOO_LARGE, request.size() + " bytes is above the limit of " + limits.maxFileSize());
            }
            Path target = at.target();
            if (target == null) throw notFound(request.name()); // the folder it would go in doesn't exist
            boolean exists = Files.exists(target, NOFOLLOW_LINKS);
            if (exists && regularFile(target) == null) {
                throw new Refused(ErrorCode.NAME_UNAVAILABLE, quote(request.name())
                        + (isFolder(target) ? " is a folder" : " is taken by something that is not a file"));
            }
            if (exists && hidden(target)) throw new Refused(ErrorCode.NAME_UNAVAILABLE, takenByHidden(request.name()));
            if (exists && linked(share, target)) throw new Refused(ErrorCode.NAME_UNAVAILABLE, takenByLinked(request.name()));
            if (exists && !request.overwrite()) {
                throw new Refused(ErrorCode.ALREADY_EXISTS, quote(request.name()) + " exists and OVERWRITE is not set");
            }
            String key = Names.normalize(share.name()) + "\0" + name;
            recordBeforeChanging("UPLOAD " + quote(request.name()) + " to " + quote(share.name()) + ", " + request.size() + " bytes");
            if (!uploading.add(key)) throw new Refused(ErrorCode.BUSY, "another upload to " + quote(request.name()) + " is in progress");
            try {
                receive(request, share, name, target);
            } finally {
                uploading.remove(key);
            }
            // Only now, with the name released: a client told OK may upload to the same name at
            // once, on this connection or another, and must not be answered BUSY by this upload.
            send(FrameType.OK, new byte[0]);
        }

        /**
         * Refuses an upload that won't fit on the disk holding its share with
         * {@code limits.keepFreeBytes()} still free afterwards (7.6 rule 1). What this upload still
         * has to write counts, and so does what the other uploads in progress in this share have
         * left to write: each partial upload's name carries its declared size. Called under the
         * share's lock, so two uploads to one share can't both take the last of the room. Uploads
         * to other shares on the same disk aren't counted; if they fill it first, the write fails
         * and the upload is kept for resume, as before.
         */
        /** A partial upload this request may continue: RESUME asked, a regular file with no other name, not too long. */
        private static boolean resumable(Upload request, Path partial) throws IOException {
            return request.resume() && Files.isRegularFile(partial, NOFOLLOW_LINKS) && names(partial) == 1
                    && Files.size(partial) <= request.size();
        }

        private void requireRoomOnDisk(Upload request, Share share, Path staging, Path partial, Set<Path> held)
                throws IOException, Refused {
            long have = resumable(request, partial) ? Files.size(partial) : 0;
            long needed = request.size() - have;
            long othersLeft = 0;
            try (DirectoryStream<Path> entries = Files.newDirectoryStream(staging, "*.part")) {
                for (Path entry : entries) {
                    if (held.contains(entry)) continue;
                    String[] parts = entry.getFileName().toString().split("\\.");
                    if (parts.length < 3) continue;
                    try {
                        othersLeft += Math.max(0, Long.parseLong(parts[parts.length - 2]) - Files.size(entry));
                    } catch (NumberFormatException | IOException ignored) {
                        // Not one of ours, or gone already.
                    }
                }
            }
            long free = Files.getFileStore(staging).getUsableSpace();
            long left = free - othersLeft - needed;
            if (left < limits.keepFreeBytes()) {
                throw new Refused(ErrorCode.QUOTA_EXCEEDED, needed + " more bytes don't fit on the disk holding " + quote(share.name())
                        + ": " + free + " bytes are free, " + othersLeft + " of them promised to uploads in progress, and "
                        + limits.keepFreeBytes() + " are kept free");
            }
        }

        private void receive(Upload request, Share share, String name, Path target) throws IOException, Refused {
            Path staging = share.root().resolve(STAGING_DIRECTORY);
            String upload = uploadId(user, name);
            Path partial = staging.resolve(upload + "." + request.size() + ".part");
            MessageDigest digest = sha256();
            long offset = 0;
            FileChannel file;
            // The staging file is the reservation: its name carries the declared size, and usage
            // is always computed from what is on disk. Checking the room and creating the file
            // under one lock is what makes the reservation atomic: of two uploads that each fit
            // alone, the second sees the first one's file. No reservation is held in memory, so
            // none can leak, and it is released by deleting or storing the file. (What is in
            // memory, in replacing, can only lower a reservation, and is rechecked before storing.)
            try {
                createStaging(staging);
                synchronized (quotaLocks.computeIfAbsent(share.root(), r -> new Object())) {
                    // Refused first, changed second: an UPLOAD answered with an ERROR leaves a
                    // partial upload kept from before exactly as it was (7.6 rule 4).
                    // What this user already holds for this name: at most one partial upload of
                    // this size, which may be resumed, and any of other sizes, which can't be.
                    // Approving this upload discards the others (7.6 rule 4), so none of them
                    // is counted against it.
                    Set<Path> held = new HashSet<>();
                    held.add(partial);
                    try (DirectoryStream<Path> entries = Files.newDirectoryStream(staging, upload + ".*.part")) {
                        for (Path entry : entries) held.add(entry);
                    }
                    if (share.capacity() > 0) {
                        long used = usage(share, held);
                        long needed = roomNeeded(request, target);
                        if (used + needed > share.capacity()) {
                            throw new Refused(ErrorCode.QUOTA_EXCEEDED, needed + " more bytes don't fit in " + quote(share.name())
                                    + ": " + used + " of " + share.capacity() + " are used or reserved");
                        }
                    }
                    requireRoomOnDisk(request, share, staging, partial, held);
                    for (Path other : held) {
                        if (other.equals(partial)) continue;
                        Files.deleteIfExists(other);
                        replacing.remove(other);
                    }
                    // A partial upload with another name (a hard link) is never resumed: appending to
                    // it would write into whatever file that other name is. Deleting it removes
                    // only the name in staging.
                    if (resumable(request, partial)) {
                        offset = Files.size(partial);
                    } else {
                        Files.deleteIfExists(partial);
                    }
                    if (request.overwrite()) replacing.put(partial, target);
                    else replacing.remove(partial);
                    if (offset == 0) {
                        // CREATE_NEW: nothing put at this name since the delete is opened.
                        file = FileChannel.open(partial, StandardOpenOption.CREATE_NEW, StandardOpenOption.READ,
                                StandardOpenOption.WRITE, NOFOLLOW_LINKS);
                    } else {
                        file = FileChannel.open(partial, StandardOpenOption.READ, StandardOpenOption.WRITE, NOFOLLOW_LINKS);
                        if (names(partial) != 1) {
                            file.close();
                            throw new IOException("the partial upload was given another name while it was opened");
                        }
                    }
                }
            } catch (IOException e) {
                throw new Refused(ErrorCode.STORAGE_ERROR, "couldn't prepare the upload: " + Failures.describe(e));
            }

            // After UPLOAD_OK the client is sending DATA and not reading: every failure from
            // here to END is fatal. keep says what happens to the bytes received so far.
            boolean keep = true;
            boolean stored = false;
            try (file) {
                ByteBuffer buffer = ByteBuffer.allocate(Frames.MAX_PAYLOAD);
                for (long position = 0; position < offset; ) { // the digest covers what is already held
                    buffer.clear();
                    buffer.limit((int) Math.min(buffer.capacity(), offset - position));
                    int n = file.read(buffer, position);
                    if (n <= 0) throw new IOException("the partial upload changed while it was being read");
                    digest.update(buffer.array(), 0, n);
                    position += n;
                }
                file.position(offset);
                send(FrameType.UPLOAD_OK, new UploadOk(offset).encode());

                long remaining = request.size() - offset;
                long started = System.nanoTime();
                End end;
                while (true) {
                    Frames.Header header = header(limits.stallMs(), "upload data");
                    if (header == null) throw new EOFException("the client closed " + remaining + " bytes before the end of the upload");
                    if (header.type() == FrameType.DATA) {
                        try {
                            Messages.requireDataLength(header.length());
                            if (header.length() > remaining) {
                                throw new ProtocolException(ErrorCode.MALFORMED_FRAME, "DATA of " + header.length()
                                        + " bytes when only " + remaining + " are still expected");
                            }
                        } catch (ProtocolException e) {
                            keep = false;
                            throw e;
                        }
                        byte[] data = new byte[header.length()];
                        readFully(data, 0, data.length, limits.stallMs(), "upload data");
                        try {
                            ByteBuffer chunk = ByteBuffer.wrap(data);
                            while (chunk.hasRemaining()) file.write(chunk);
                        } catch (IOException e) {
                            throw new ProtocolException(ErrorCode.STORAGE_ERROR, "couldn't write the upload: " + Failures.describe(e));
                        }
                        digest.update(data);
                        remaining -= data.length;
                        requireRate(started, request.size() - offset - remaining, "upload");
                    } else if (header.type() == FrameType.END) {
                        keep = false; // from here the upload either completes or is discarded
                        if (remaining > 0) {
                            throw new ProtocolException(ErrorCode.MALFORMED_FRAME, "END with " + remaining + " bytes still expected");
                        }
                        end = End.parse(payload(header));
                        break;
                    } else {
                        keep = false;
                        throw new ProtocolException(ErrorCode.UNEXPECTED_FRAME, header.type() + " during an upload");
                    }
                }

                // The client has stopped sending and is waiting for OK or ERROR: not fatal again.
                if (!MessageDigest.isEqual(end.sha256(), digest.digest())) {
                    throw new Refused(ErrorCode.HASH_MISMATCH, "the SHA-256 of " + quote(request.name())
                            + " does not match the digest in END; the upload was discarded");
                }
                file.force(true); // on disk before it becomes visible and is acknowledged
                // Under the share's quota lock: moving the file out of staging and into the share
                // is two directory changes, and a usage count taken between them, or while a
                // directory is being read, could see the file in neither place and admit an
                // upload there is no room for.
                try {
                    synchronized (quotaLocks.computeIfAbsent(share.root(), r -> new Object())) {
                        // The folder the file goes into may have been deleted or moved away (7).
                        Path stillThere = follow(share, name);
                        if (stillThere == null || !stillThere.equals(target)) {
                            throw new Refused(ErrorCode.NOT_FOUND, "the folder " + quote(Names.parentPath(name))
                                    + " is gone; the upload was discarded");
                        }
                        // Whatever OVERWRITE says, a name that has meanwhile been taken by a folder,
                        // a link, or a file this protocol does not show cannot be written onto.
                        if (Files.exists(target, NOFOLLOW_LINKS) && regularFile(target) == null) {
                            throw new Refused(ErrorCode.NAME_UNAVAILABLE, quote(request.name()) + " is now taken by something that is not a file");
                        }
                        if (hidden(target)) throw new Refused(ErrorCode.NAME_UNAVAILABLE, takenByHidden(request.name()));
                        if (Files.exists(target, NOFOLLOW_LINKS) && linked(share, target)) {
                            throw new Refused(ErrorCode.NAME_UNAVAILABLE, takenByLinked(request.name()));
                        }
                        if (request.overwrite()) {
                            // The room was granted against the file being replaced. If that file
                            // has been deleted or renamed away since, the whole upload needs room.
                            if (share.capacity() > 0) {
                                long used = usage(share, Set.of(partial));
                                long needed = roomNeeded(request, target);
                                if (used + needed > share.capacity()) {
                                    throw new Refused(ErrorCode.QUOTA_EXCEEDED, "the file " + quote(request.name())
                                            + " was to replace is gone, and " + needed + " more bytes don't fit in " + quote(share.name())
                                            + ": " + used + " of " + share.capacity() + " are used or reserved");
                                }
                            }
                            Files.move(partial, target, ATOMIC_MOVE, REPLACE_EXISTING);
                        } else {
                            placeWithoutReplacing(partial, target);
                        }
                    }
                } catch (FileAlreadyExistsException e) {
                    if (regularFile(target) == null) {
                        throw new Refused(ErrorCode.NAME_UNAVAILABLE, quote(request.name()) + " is now taken by something that is not a file");
                    }
                    throw new Refused(ErrorCode.ALREADY_EXISTS, quote(request.name()) + " was created during the upload and OVERWRITE is not set");
                } catch (IOException e) {
                    throw new Refused(ErrorCode.STORAGE_ERROR, "received all of " + quote(request.name())
                            + " but couldn't store it: " + (inUse(e, target) ? IN_USE : Failures.describe(e)));
                }
                flushFolder(target.getParent()); // the name, like the content, on disk before OK
                stored = true;
                note("UPLOAD " + quote(request.name()) + " to " + quote(share.name()) + ": stored " + request.size()
                        + " bytes" + (offset > 0 ? " (resumed at " + offset + ")" : ""));
            } catch (ProtocolException e) {
                keep = false; // a protocol violation: nothing of this upload is trusted
                throw e;
            } finally {
                if (!stored && !keep) Files.deleteIfExists(partial);
                if (stored || !keep) replacing.remove(partial);
                if (!stored && keep) note("UPLOAD " + quote(request.name()) + ": interrupted, kept for resume");
            }
        }
    }

    // ------------------------------------------------------------------ files

    private static final boolean WINDOWS = System.getProperty("os.name", "").startsWith("Windows");
    private static final String IN_USE = "the file it replaces is open in another program, and Windows can't replace an"
            + " open file; the upload was discarded and can be sent again once that program lets go";
    private static final String IN_USE_MAYBE = "on Windows this is usually a file open in another program";

    /**
     * Whether replacing {@code target} failed because another program has it open: on Windows,
     * MoveFileEx answers a file open elsewhere with "access denied" or a sharing violation, while
     * the file itself is still there (refused, and said so).
     */
    static boolean inUse(IOException failure, Path target) {
        return WINDOWS && failure instanceof FileSystemException
                && !(failure instanceof NoSuchFileException) && !(failure instanceof FileAlreadyExistsException)
                && regularFile(target) != null;
    }

    /** A path as received, normalized, and where it is in the share (null: its folder doesn't exist). */
    private record Located(String path, Path target) {
    }

    /** The attributes of whatever is at {@code path}, links not followed; null if nothing is there. */
    private static BasicFileAttributes attributesOf(Path path) {
        try {
            return Files.readAttributes(path, BasicFileAttributes.class, NOFOLLOW_LINKS);
        } catch (IOException e) {
            return null;
        }
    }

    /** The attributes of {@code path} if it is a regular file itself (a link to one is not), else null. */
    private static BasicFileAttributes regularFile(Path path) {
        try {
            BasicFileAttributes attributes = Files.readAttributes(path, BasicFileAttributes.class, NOFOLLOW_LINKS);
            return attributes.isRegularFile() ? attributes : null;
        } catch (IOException e) {
            return null;
        }
    }

    /**
     * Gives {@code from} the name {@code to} only if nothing has that name: a hard link fails
     * atomically when the name is taken, where a check followed by a rename would replace a file
     * created in between. Throws FileAlreadyExistsException if the name is taken.
     */
    private static void placeWithoutReplacing(Path from, Path to) throws IOException {
        try {
            Files.createLink(to, from);
        } catch (UnsupportedOperationException | FileSystemException e) {
            if (e instanceof FileAlreadyExistsException exists) throw exists;
            // No hard links on this filesystem: fall back to check-then-move.
            if (Files.exists(to, NOFOLLOW_LINKS)) throw new FileAlreadyExistsException(to.toString());
            Files.move(from, to, ATOMIC_MOVE);
            return;
        }
        Files.delete(from);
    }

    /**
     * The valid names in a share, in protocol order. A name that breaks the rules of section 5.1,
     * or isn't in NFC, can't be offered to clients; rather than vanish silently, each is logged
     * the first time it is seen. Names beginning with "." are reserved, not mistakes, and aren't
     * logged.
     */
    private List<String> scan(Share share) throws IOException {
        return scan(share, share.root(), "");
    }

    /** {@link #scan(Share)} for one folder of a share; {@code folderPath} names it in the log. */
    private List<String> scan(Share share, Path folder, String folderPath) throws IOException {
        List<String> names = new ArrayList<>();
        try (DirectoryStream<Path> entries = Files.newDirectoryStream(folder)) {
            for (Path entry : entries) {
                String name = entry.getFileName().toString();
                String why = Names.whyInvalid(name, limits.maxNameBytes());
                if (why == null && !Names.normalize(name).equals(name)) {
                    why = "the name is not in Unicode Normalization Form C (rename it to its composed form)";
                }
                if (why == null) {
                    names.add(name);
                } else if (!name.startsWith(".") && reportedHidden.add(share.name() + "\0" + Names.join(folderPath, name))) {
                    log("hidden in share " + quote(share.name()) + ": " + quote(Names.join(folderPath, name)) + ": " + why);
                }
            }
        }
        names.sort(Names::compare);
        return names;
    }

    /**
     * What a principal's uploads to one name have in common. A partial upload is kept as
     * {@code <this>.<declared size>.part}: only one of the same size may be resumed, and the
     * others can be found, and discarded, when the name is uploaded to again.
     */
    private static String uploadId(String user, String name) {
        byte[] hash = sha256().digest((user + "\0" + name).getBytes(StandardCharsets.UTF_8));
        return HexFormat.of().formatHex(hash, 0, 16);
    }

    /**
     * The bytes counted against a share: every regular file in it, plus the declared size of
     * every upload in progress or kept for resume (not the bytes received so far: the room is
     * reserved when the upload is approved), less the file it will replace if it was approved
     * with OVERWRITE and that file is still there. {@code except}: staging files to leave out, the caller's own.
     */
    private long usage(Share share, Set<Path> except) throws IOException {
        Path staging = share.root().resolve(STAGING_DIRECTORY);
        long[] files = {0};
        // Every regular file at any depth (7.2), links and junctions not followed; staging is counted below.
        Files.walkFileTree(share.root(), new SimpleFileVisitor<>() {
            @Override
            public FileVisitResult preVisitDirectory(Path dir, BasicFileAttributes attributes) {
                if (dir.equals(staging)) return FileVisitResult.SKIP_SUBTREE;
                return dir.equals(share.root()) || Folders.isPlain(attributes) ? FileVisitResult.CONTINUE : FileVisitResult.SKIP_SUBTREE;
            }

            @Override
            public FileVisitResult visitFile(Path file, BasicFileAttributes attributes) {
                if (attributes.isRegularFile()) files[0] += attributes.size();
                return FileVisitResult.CONTINUE;
            }

            @Override
            public FileVisitResult visitFileFailed(Path file, IOException e) {
                return FileVisitResult.CONTINUE; // gone meanwhile, or unreadable: not counted
            }
        });
        long total = files[0];
        if (Folders.isPlain(staging)) {
            try (DirectoryStream<Path> entries = Files.newDirectoryStream(staging, "*.part")) {
                for (Path entry : entries) {
                    if (except.contains(entry)) continue;
                    String[] parts = entry.getFileName().toString().split("\\.");
                    long declared;
                    try {
                        declared = parts.length == 3 ? Long.parseLong(parts[1]) : -1;
                    } catch (NumberFormatException e) {
                        declared = -1;
                    }
                    BasicFileAttributes attributes = regularFile(entry);
                    if (attributes == null) continue;
                    long reserved = declared >= 0 ? declared : attributes.size();
                    Path replaced = replacing.get(entry);
                    BasicFileAttributes old = replaced == null ? null : regularFile(replaced);
                    if (old != null) reserved = Math.max(0, reserved - old.size()); // already counted above
                    total += reserved;
                }
            }
        }
        return total;
    }

    /**
     * The name the entry at {@code path} really has in its directory, or null if nothing is
     * there. On a filesystem that compares names without regard to case or normalization form
     * this can differ from the name asked for. The directory is the only witness: its entries
     * are read as stored. One pass looks for the name itself, which is all that happens where
     * names are compared exactly; only if it is absent is each entry asked whether it is the
     * same file.
     */
    private static String storedName(Path path) {
        if (!Files.exists(path, NOFOLLOW_LINKS)) return null;
        String asked = path.getFileName().toString();
        List<Path> others = new ArrayList<>();
        try (DirectoryStream<Path> entries = Files.newDirectoryStream(path.getParent())) {
            for (Path entry : entries) {
                if (entry.getFileName().toString().equals(asked)) return asked;
                others.add(entry);
            }
            Object key = Files.readAttributes(path, BasicFileAttributes.class, NOFOLLOW_LINKS).fileKey();
            String found = null;
            for (Path entry : others) {
                Object otherKey;
                try {
                    otherKey = Files.readAttributes(entry, BasicFileAttributes.class, NOFOLLOW_LINKS).fileKey();
                } catch (IOException gone) {
                    continue;
                }
                if (key == null || !key.equals(otherKey)) continue;
                String stored = entry.getFileName().toString();
                // Hard links give one file several entries: prefer the one the name asked for reads as.
                if (Names.normalize(stored).equalsIgnoreCase(asked)) return stored;
                if (found == null) found = stored;
            }
            return found != null ? found : asked;
        } catch (IOException e) {
            return asked; // gone meanwhile, or unreadable: the request itself will say so
        }
    }

    /** What an upload adds to its share: its size, less the file it replaces while that file is there. */
    private static long roomNeeded(Upload request, Path target) {
        BasicFileAttributes old = request.overwrite() ? regularFile(target) : null;
        return old == null ? request.size() : Math.max(0, request.size() - old.size());
    }

    /**
     * Null if the filesystem under {@code folder} keeps a name as it was written; otherwise why
     * it can't hold a share. HFS+ (Mac OS Extended) stores every name decomposed (NFD), so a
     * name with an accent, stored in NFC as the protocol requires, would read back in a form
     * the server hides from every client, so such a share is refused. Tried with a
     * dot-file, which the server never lists, removed at once. If nothing can be written there,
     * this says nothing: the first request that writes will say why.
     */
    public static String namesRewritten(Path folder) {
        String written = ".portus-name-probe-\u00e9-" + ProcessHandle.current().pid() + "-" + System.nanoTime();
        Path probe = folder.resolve(written);
        try {
            Files.createFile(probe);
        } catch (IOException | UnsupportedOperationException e) {
            return null;
        }
        try (DirectoryStream<Path> entries = Files.newDirectoryStream(folder, ".portus-name-probe-*")) {
            for (Path entry : entries) {
                String read = entry.getFileName().toString();
                if (read.equals(written)) return null;
                if (Names.normalize(read).equals(written)) {
                    return "the filesystem under it rewrites file names (it stored \"\u00e9\" decomposed, as Mac OS Extended"
                            + " (HFS+) does), so a name with an accent would be stored and then hidden from every client"
                            + ". Put the share on a volume that keeps names as written, such as APFS, NTFS or ext4";
                }
            }
            return null;
        } catch (IOException e) {
            return null;
        } finally {
            try {
                Files.deleteIfExists(probe);
            } catch (IOException ignored) {
                // a dot-file, never listed; the next probe tries again
            }
        }
    }

    /** Creates a share's directory, clears its stale partial uploads and reports hidden names, once. */
    private void prepare(Share share) throws IOException {
        if (prepared.contains(share.root())) return;
        synchronized (prepareLocks.computeIfAbsent(share.root(), r -> new Object())) { // once, not once per connection
            if (prepared.contains(share.root())) return;
            prepareOnce(share);
        }
    }

    private void prepareOnce(Share share) throws IOException {
        Files.createDirectories(share.root());
        String rewritten = namesRewritten(share.root());
        if (rewritten != null) throw new IOException("share " + quote(share.name()) + " (" + share.root() + "): " + rewritten);
        removeStalePartials(share);
        scan(share);
        prepared.add(share.root());
    }

    /** False if there is an audit log and the entry could not be written to it. */
    private boolean audit(String event, String user, String key, String peer, String detail) {
        if (audit == null) return true;
        try {
            audit.record(event, user, key, peer, detail);
            return true;
        } catch (IOException | RuntimeException e) {
            log("ALERT: THE AUDIT LOG COULD NOT BE WRITTEN (" + Failures.describe(e) + "). Uploads, deletes and renames"
                    + " are refused until it can; reads are still served and are NOT being recorded. Lost entry: " + event + " " + detail);
            return false;
        }
    }

    private void removeStalePartials(Share share) {
        Path staging = share.root().resolve(STAGING_DIRECTORY);
        if (!Folders.isPlain(staging)) return;
        long cutoff = System.currentTimeMillis() - limits.partialRetentionMs();
        try (DirectoryStream<Path> entries = Files.newDirectoryStream(staging, "*.part")) {
            for (Path entry : entries) {
                if (Files.getLastModifiedTime(entry, NOFOLLOW_LINKS).toMillis() < cutoff) {
                    Files.deleteIfExists(entry);
                    replacing.remove(entry);
                }
            }
        } catch (IOException e) {
            log("couldn't clear old partial uploads in " + quote(share.name()) + ": " + Failures.describe(e));
        }
    }

    private static MessageDigest sha256() {
        try {
            return MessageDigest.getInstance("SHA-256");
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e); // every JDK has SHA-256
        }
    }

    private static void closeQuietly(Socket socket) {
        try {
            socket.close();
        } catch (IOException ignored) {
        }
    }

    /**
     * Closes the socket if a download makes no progress for the stall time. A blocked write has
     * no timeout of its own, so a client that stops reading would otherwise hold the connection
     * and the open file forever.
     */
    private static final class Stall implements AutoCloseable {
        private final Thread watcher;
        private volatile long lastProgress = System.nanoTime();
        private volatile boolean done;

        Stall(Socket socket, long stallMs) {
            watcher = Thread.ofVirtual().start(() -> {
                while (!done) {
                    try {
                        Thread.sleep(Math.max(10, stallMs / 4));
                    } catch (InterruptedException e) {
                        return;
                    }
                    if (!done && (System.nanoTime() - lastProgress) / 1_000_000L > stallMs) {
                        closeQuietly(socket);
                        return;
                    }
                }
            });
        }

        void progress() {
            lastProgress = System.nanoTime();
        }

        @Override
        public void close() {
            done = true;
            watcher.interrupt();
        }
    }
}
