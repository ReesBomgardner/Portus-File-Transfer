package portus;

import portus.protocol.FrameType;
import portus.protocol.Frames;
import portus.protocol.Messages;
import portus.protocol.Messages.*;
import portus.protocol.ProtocolException;
import portus.protocol.ErrorCode;
import portus.server.AuditLog;
import portus.server.Policy;
import portus.server.FileServer;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.FileVisitResult;
import java.nio.file.SimpleFileVisitor;
import java.nio.file.attribute.BasicFileAttributes;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.Set;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;

/**
 * Fuzz target for the server's upload and download state machine, in the form Jazzer and
 * libFuzzer expect: {@code make fuzz JAZZER=/path/to/jazzer TARGET=ServerStateFuzzer}.
 *
 * <p>One real server runs for the whole fuzzing process, inside TLS on the loopback
 * interface, with its policy, quota and audit log. Each input is read as a list of operations
 * for one user, alice, and played against it over up to five connections: well-formed
 * requests with names, sizes, offsets and flags picked by the input (valid and not), uploads
 * sent in pieces, right or corrupted, ended with the right digest or a wrong one, connections
 * dropped mid-transfer and resumed, and frames of arbitrary bytes in between. Everything
 * uploaded is a known function of its name and position, so a file's content can be judged
 * from the file alone.
 *
 * <p>What must hold, whatever the input:
 * <ul>
 * <li>the server never answers {@code INTERNAL_ERROR}, never logs an alert, and every frame
 *     it sends parses and is one a server may send;</li>
 * <li>a request made in order gets its own kind of answer or {@code ERROR}, within a bound;</li>
 * <li>an upload is confirmed only if every byte was right, all of them arrived, and the digest
 *     was the file's; a resumed upload starts no further than what was sent before;</li>
 * <li>every file in the writable share has a SHA-256 that a client put in an {@code END}:
 *     the server stores nothing nobody vouched for;</li>
 * <li>a download delivers exactly the bytes from the offset to the size it announced, and from
 *     the start they hash to the digest it sends;</li>
 * <li>the files stored never exceed the share's capacity (reservations are not added: an
 *     upload that replaces a file reserves only the difference, and one whose file was renamed
 *     away is counted in full until it is refused, 7.6 rule 2); nothing appears outside the
 *     share or under a name that is not a valid one; the read-only share and another user's
 *     share are never changed, listed or read;</li>
 * <li>every connection ends, and the audit log still verifies.</li>
 * </ul>
 * A violation is thrown as an {@link AssertionError} carrying the operations played and the
 * server's log.
 *
 * <p>Each input costs a TLS handshake per connection and several audit entries, each forced
 * to disk: tens of inputs a second, not the frame parser's hundreds of thousands. The
 * server's files go to {@code /dev/shm} where there is one; elsewhere (macOS) point
 * {@code -Dportus.fuzz.dir} at a RAM disk or expect it to be slower still. Run with no arguments it plays a
 * fixed set of sequences and seeded random ones: that is what {@code make test} does, and it
 * is a smoke test, not fuzzing.
 */
public final class ServerStateFuzzer {
    private static final String[] SHARES = {"rw", "rw", "rw", "ro", "other", "nope"};
    private static final String[] NAMES = {"a", "b", "c.txt", "é", "a", "b", "é", "..", "a/b", ".portus-staging", "", "x".repeat(256)};
    /** The first four are the distinct valid names; 4 to 6 are the same names again, the last one not in NFC (the server normalizes).
     *  "a/b" is a path, valid only once a folder "a" was made. */
    private static final int VALID_NAMES = 4;
    /** Each name's canonical index; -1 for a name that is never valid. "a/b" is its own file, 7. */
    private static final int[] SAME_AS = {0, 1, 2, 3, 0, 1, 3, -1, 7};
    private static final long[] SIZES = {0, 1, 100, 4096, 40_000, 65_536, 65_537, 1L << 40};
    private static final long[] OFFSETS = {0, 0, 1, 50, 4096, 65_536, 1L << 40, Long.MAX_VALUE};
    private static final int[] LIMITS = {0, 1, 2, 1000};
    private static final long CAPACITY = 96 * 1024, MAX_FILE = 64 * 1024;
    private static final int MAX_CONNECTIONS_PER_INPUT = 5;
    private static final long REPLY_MS = 10_000;

    // ------------------------------------------------------------------ the server under test

    private static FileServer server;
    private static AuditLog audit;
    private static Path root, rw, ro, other, auditFile;
    private static final List<String> serverLog = new CopyOnWriteArrayList<>();
    private static final Set<String> seedHashes = new HashSet<>();
    private static byte[] roSeed, otherSeed;
    private static long inputs;
    private static javax.net.ssl.SSLSocketFactory clientSockets;

    /**
     * The size at which the audit log is verified a last time and the server is started afresh
     * with an empty folder. The log only grows, so without this a long run fills a RAM disk (the
     * server then rightly refuses every change and logs an alert) and each verification, which
     * reads the whole log, takes longer than the last.
     */
    private static final long AUDIT_LIMIT = 64L << 20;
    private static boolean cleanupHooked;

    private static synchronized void start() {
        if (server != null) return;
        allowLoopbackConnections();
        try {
            // The audit log is forced to disk for every entry, several per connection, and that is
            // most of the time an input takes. A memory-backed folder removes it: portus.fuzz.dir
            // names one, and /dev/shm is used where it exists.
            String chosen = System.getProperty("portus.fuzz.dir");
            Path parent = chosen != null ? Path.of(chosen) : Files.isWritable(Path.of("/dev/shm")) ? Path.of("/dev/shm") : null;
            root = parent != null ? Files.createTempDirectory(parent, "portus-fuzz") : Files.createTempDirectory("portus-fuzz");
            System.err.println("ServerStateFuzzer: the server's files are in " + root
                    + (parent == null ? " (not memory-backed: set -Dportus.fuzz.dir, or FUZZ_DIR with make fuzz)" : ""));
            rw = Files.createDirectory(root.resolve("rw"));
            ro = Files.createDirectory(root.resolve("ro"));
            other = Files.createDirectory(root.resolve("other"));
            roSeed = content(9, 1000);
            otherSeed = content(10, 1000);
            Files.write(ro.resolve("a"), roSeed);
            Files.write(other.resolve("a"), otherSeed);
            seedHashes.add(sha256(roSeed));
            Path keys = TestKeys.authorizeAliceAndBob(root.resolve("authorized_keys"));
            auditFile = root.resolve("audit.log");
            audit = new AuditLog(auditFile, System::currentTimeMillis);
            Policy policy = Policy.builder()
                    .share("rw", rw, CAPACITY).grant("alice", "rw", true)
                    .share("ro", ro, 0).grant("alice", "ro", false)
                    .share("other", other, 0).grant("bob", "other", true)
                    .build();
            FileServer.Limits limits = new FileServer.Limits(5_000, 5_000, 30, 5_000, 1, 120_000, 8, MAX_FILE, 255,
                    60 * 60_000L, 5_000, 32, 64, 200, 0);
            server = new FileServer(() -> policy, new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), limits,
                    serverLog::add, TestKeys.SERVER, keys, System::currentTimeMillis, audit);
            server.start();
            clientSockets = portus.protocol.tls.Tls.context(TestKeys.ALICE, TestKeys.ANY_SERVER).getSocketFactory();
            if (!cleanupHooked) {
                cleanupHooked = true;
                Runtime.getRuntime().addShutdownHook(new Thread(ServerStateFuzzer::stop));
            }
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    /** Stops the server and deletes its folder. */
    private static synchronized void stop() {
        if (server == null) return;
        server.close();
        server = null;
        try {
            audit.close();
        } catch (IOException ignored) {
        }
        try (var paths = Files.walk(root)) {
            paths.sorted(java.util.Comparator.reverseOrder()).forEach(p -> p.toFile().delete());
        } catch (IOException ignored) {
        }
    }

    /** Past {@link #AUDIT_LIMIT}: verifies the whole log, then starts again with an empty folder. */
    private static synchronized void renewIfTheLogIsLarge() {
        try {
            if (Files.size(auditFile) < AUDIT_LIMIT) return;
            verifyAudit();
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
        stop();
        start();
    }

    /**
     * Newer Jazzer releases (0.2x and later) report every outgoing connection as a possible
     * server-side request forgery unless the target says which ones it expects. This target
     * connects only to its own server, on this machine: that is allowed, and anything else is
     * still reported. Called by reflection, so that the target compiles and runs (in
     * {@code make test}) without Jazzer's API; under an older Jazzer without the check, nothing
     * happens.
     */
    private static void allowLoopbackConnections() {
        try {
            Class<?> detectors = Class.forName("com.code_intelligence.jazzer.api.BugDetectors");
            java.util.function.BiPredicate<String, Integer> loopback = (host, port) ->
                    host != null && (host.equals("localhost") || host.equals("127.0.0.1") || host.equals("::1")
                            || host.equals("0:0:0:0:0:0:0:1"));
            detectors.getMethod("allowNetworkConnections", java.util.function.BiPredicate.class).invoke(null, loopback);
        } catch (ReflectiveOperationException | LinkageError notJazzer) {
            // Not under Jazzer, or a Jazzer without the check.
        }
    }

    /** The byte every upload of name {@code index} carries at {@code position}. */
    private static byte at(int index, long position) {
        return (byte) (index * 31 + position * 7 + (position >>> 8) * 13 + 1);
    }

    private static byte[] content(int index, long from, int length) {
        byte[] bytes = new byte[length];
        for (int i = 0; i < length; i++) bytes[i] = at(index, from + i);
        return bytes;
    }

    private static byte[] content(int index, int size) {
        return content(index, 0, size);
    }

    // ------------------------------------------------------------------ one input

    public static void fuzzerTestOneInput(byte[] data) {
        start();
        renewIfTheLogIsLarge();
        new Run(data).play();
    }

    private static final class Finding extends AssertionError {
        Finding(String message) {
            super(message);
        }
    }

    /** A frame from the server, or the end of the connection. */
    private record Reply(FrameType type, byte[] payload, String problem) {
        boolean closed() {
            return type == null;
        }
    }

    private static final class Run {
        private final byte[] data;
        private int at;
        private final List<String> trace = new ArrayList<>();
        /** Digests this input put in an END frame: the only contents the server may store. */
        private final Set<String> vouched = new HashSet<>();
        /** Per name and size: how many bytes an interrupted upload may have left behind, and whether any was wrong. */
        private final Map<String, Long> sentBefore = new HashMap<>();
        private final Set<String> tainted = new HashSet<>();
        /** A raw frame was sent: it may have started or fed an upload, so what the server holds for resume is not known. */
        private boolean unknownPartials;
        /**
         * Per name and size, uploads the server began at offset 0 since the last raw frame. It
         * then deleted whatever it held for the name, so what it holds is known again.
         */
        private final Set<String> settled = new HashSet<>();

        private Socket socket;
        private OutputStream out;
        private LinkedBlockingQueue<Reply> replies;
        private int connections;
        /** False once frames were sent that the model can't pair with answers. */
        private boolean inStep;
        // The upload in progress on this connection, as the model understands it.
        private boolean uploading, uploadTainted;
        private int uploadName;
        private long uploadSize, uploadPosition;

        Run(byte[] data) {
            this.data = data;
        }

        private boolean more() {
            return at < data.length;
        }

        private int next() {
            return at < data.length ? data[at++] & 0xFF : 0;
        }

        void play() {
            serverLog.clear();
            try {
                reset();
                connect();
                for (int steps = 0; more() && steps < 64; steps++) {
                    if (socket == null) { // the server closed, as it does after a fatal error: carry on with a new connection
                        if (connections >= MAX_CONNECTIONS_PER_INPUT) break;
                        disconnect();
                        connect();
                    }
                    step();
                }
                disconnect();
                afterwards();
            } catch (IOException e) {
                throw new Finding(report("the harness itself failed: " + e));
            } catch (Finding f) {
                disconnectQuietly();
                throw new Finding(report(f.getMessage()));
            }
        }

        private String report(String what) {
            return what + "\n  operations: " + trace + "\n  input: " + HexFormat.of().formatHex(data)
                    + "\n  server log: " + serverLog;
        }

        // -------------------------------------------------------------- connections

        private void connect() throws IOException {
            connections++;
            // One TLS context for the whole run: building one opens the key file, which is slow by design.
            javax.net.ssl.SSLSocket tls = (javax.net.ssl.SSLSocket) clientSockets.createSocket(InetAddress.getLoopbackAddress(), server.port());
            tls.setSSLParameters(portus.protocol.tls.Tls.parameters(tls.getSSLParameters()));
            tls.setTcpNoDelay(true); // as the real client does: without it every small request waits out a delayed ACK
            tls.startHandshake();
            socket = tls;
            out = socket.getOutputStream();
            LinkedBlockingQueue<Reply> queue = new LinkedBlockingQueue<>();
            replies = queue;
            InputStream in = socket.getInputStream();
            Thread.ofVirtual().start(() -> {
                try {
                    while (true) {
                        Frames.Header header = Frames.readHeader(in);
                        byte[] payload = Frames.readPayload(in, header);
                        if (header.type().sender == FrameType.Sender.CLIENT) {
                            queue.add(new Reply(null, null, "the server sent " + header.type() + ", a frame only a client sends"));
                            return;
                        }
                        queue.add(new Reply(header.type(), payload, null));
                    }
                } catch (ProtocolException e) {
                    queue.add(new Reply(null, null, "the server sent a frame that does not parse: " + e.getMessage()));
                } catch (IOException | RuntimeException e) {
                    queue.add(new Reply(null, null, null));
                }
            });
            inStep = true;
            uploading = false;
            trace.add("connect");
            send(FrameType.HELLO, new Hello(1, 1).encode());
            Reply hello = await("HELLO");
            if (hello.closed() || hello.type() != FrameType.HELLO_OK) throw new Finding("no HELLO_OK for a valid HELLO from an authorized key");
        }

        /** Closes this side and waits for the server to finish with the connection. */
        private void disconnect() throws IOException {
            if (socket != null) {
                trace.add("close");
                closeSocket();
            }
            long end = System.nanoTime() + REPLY_MS * 1_000_000;
            while (server.openConnections() > 0) {
                if (System.nanoTime() > end) throw new Finding("a connection was still open on the server " + REPLY_MS + " ms after the client closed it");
                Thread.onSpinWait();
                Thread.yield();
            }
        }

        private void disconnectQuietly() {
            try {
                closeSocket();
                long end = System.nanoTime() + 2_000_000_000L;
                while (server.openConnections() > 0 && System.nanoTime() < end) Thread.sleep(1);
            } catch (IOException | InterruptedException ignored) {
            }
        }

        private void closeSocket() throws IOException {
            if (socket == null) return;
            if (uploading) leftBehind();
            Socket closing = socket;
            socket = null;
            try {
                closing.close();
            } catch (IOException ignored) {
            }
        }

        /** An upload cut off by a close may be kept by the server for resume. */
        private void leftBehind() {
            String key = uploadName + "/" + uploadSize;
            sentBefore.merge(key, uploadPosition, Math::max);
            if (uploadTainted) tainted.add(key);
            uploading = false;
        }

        private void send(FrameType type, byte[] payload) {
            sendRaw(Frames.encode(type, payload));
        }

        private void sendRaw(byte[] bytes) {
            if (socket == null) return;
            try {
                out.write(bytes);
                out.flush();
            } catch (IOException closed) {
                // The server has closed, as it does after a fatal error. The reader thread has
                // or will have the ERROR frame and the end of the stream.
            }
        }

        /**
         * The next frame from the server, or the end of the connection. A frame that breaks a
         * rule that holds for every frame is a finding here, whatever was asked.
         */
        private Reply await(String what) {
            Reply reply;
            try {
                reply = replies.poll(REPLY_MS, TimeUnit.MILLISECONDS);
            } catch (InterruptedException e) {
                throw new Finding("interrupted");
            }
            if (reply == null) throw new Finding("no answer to " + what + " within " + REPLY_MS + " ms, and the connection was not closed");
            if (reply.problem() != null) throw new Finding(reply.problem());
            if (reply.closed()) {
                trace.add("(closed by the server)");
                try {
                    closeSocket(); // nothing more can be asked on this connection
                } catch (IOException ignored) {
                }
                return reply;
            }
            trace.add("<" + reply.type());
            if (reply.type() == FrameType.ERROR) {
                ErrorMessage error;
                try {
                    error = ErrorMessage.parse(reply.payload());
                } catch (ProtocolException e) {
                    throw new Finding("an ERROR frame that does not parse: " + e.getMessage());
                }
                if (error.code() == ErrorCode.INTERNAL_ERROR.code) throw new Finding("the server answered INTERNAL_ERROR to " + what);
                trace.set(trace.size() - 1, "<ERROR " + String.format("%04x", error.code()) + (error.fatal() ? " fatal" : ""));
            }
            return reply;
        }

        /** In step, an answer is of the kind asked for, or ERROR, or the connection closing. */
        private Reply answerTo(String what, FrameType expected) {
            Reply reply = await(what);
            if (inStep && !reply.closed() && reply.type() != expected && reply.type() != FrameType.ERROR) {
                throw new Finding(what + " was answered with " + reply.type());
            }
            return reply;
        }

        // -------------------------------------------------------------- operations

        private void step() throws IOException {
            int op = next() % 14;
            switch (op) {
                case 0 -> upload(SHARES[next() % SHARES.length], next() % NAMES.length, SIZES[next() % SIZES.length], next() % 5);
                case 1 -> data(next() % 7, next() % 4 == 3);
                case 2 -> end(next() % 4 == 3);
                case 3 -> { // a whole upload, in order, so that deeper states are common
                    String share = SHARES[next() % SHARES.length];
                    int name = next() % NAMES.length;
                    long size = SIZES[next() % SIZES.length];
                    upload(share, name, size, next() % 4);
                    if (uploading) {
                        data(4, false);
                        if (socket != null) end(false);
                    }
                }
                case 4 -> download(SHARES[next() % SHARES.length], next() % NAMES.length, OFFSETS[next() % OFFSETS.length]);
                case 5 -> {
                    String share = SHARES[next() % SHARES.length];
                    String name = NAMES[next() % NAMES.length];
                    int flags = next() % 2 == 0 ? 0 : Messages.FLAG_RECURSIVE;
                    trace.add("DELETE " + share + "/" + show(name) + " flags " + flags);
                    send(FrameType.DELETE, new Delete(share, name, flags).encode());
                    interrupted();
                    answerTo("DELETE", FrameType.OK);
                }
                case 6 -> {
                    String share = SHARES[next() % SHARES.length];
                    String from = NAMES[next() % NAMES.length], to = NAMES[next() % NAMES.length];
                    int flags = next() % 3;
                    trace.add("RENAME " + share + "/" + show(from) + " to " + show(to) + " flags " + flags);
                    send(FrameType.RENAME, new Rename(share, from, to, flags).encode());
                    interrupted();
                    answerTo("RENAME", FrameType.OK);
                }
                case 7 -> list(SHARES[next() % SHARES.length], next() % 3 == 0 ? NAMES[next() % NAMES.length] : "",
                        next() % (VALID_NAMES + 1), LIMITS[next() % LIMITS.length]);
                case 8 -> {
                    trace.add("PING");
                    send(FrameType.PING, new byte[0]);
                    interrupted();
                    answerTo("PING", FrameType.PONG);
                }
                case 9 -> shares();
                case 11 -> {
                    String share = SHARES[next() % SHARES.length];
                    String path = NAMES[next() % NAMES.length];
                    trace.add("MKDIR " + share + "/" + show(path));
                    send(FrameType.MKDIR, new Mkdir(share, path).encode());
                    interrupted();
                    answerTo("MKDIR", FrameType.OK);
                }
                case 10 -> { // drop the connection where it stands, and come back
                    if (connections >= MAX_CONNECTIONS_PER_INPUT) return;
                    disconnect();
                    connect();
                }
                default -> raw(next(), next() % 48);
            }
        }

        /** A request sent while an upload is open ends that upload: the server must refuse and close. */
        private void interrupted() {
            uploading = false; // not kept for resume: the server discards an upload broken by another frame
        }

        private static String show(String name) {
            return name.length() > 20 ? name.substring(0, 20) + "…" : '"' + name + '"';
        }

        private void upload(String share, int name, long size, int flags) {
            interrupted();
            trace.add("UPLOAD " + share + "/" + show(NAMES[name]) + " " + size + " bytes, flags " + flags);
            send(FrameType.UPLOAD, new Upload(share, NAMES[name], size, flags).encode());
            Reply reply = answerTo("UPLOAD", FrameType.UPLOAD_OK);
            if (reply.closed() || reply.type() != FrameType.UPLOAD_OK) return;
            if (!inStep) return;
            long offset;
            try {
                offset = UploadOk.parse(reply.payload()).offset();
            } catch (ProtocolException e) {
                throw new Finding("an UPLOAD_OK that does not parse: " + e.getMessage());
            }
            // Whether "a" is a folder is read from the disk: one connection at a time, so it is the state the server saw.
            boolean known = name < SAME_AS.length && SAME_AS[name] >= 0;
            Path target = known ? rw.resolve(java.text.Normalizer.normalize(NAMES[name], java.text.Normalizer.Form.NFC)) : null;
            boolean placeable = known && Files.isDirectory(target.getParent(), LinkOption.NOFOLLOW_LINKS)
                    && !Files.isDirectory(target, LinkOption.NOFOLLOW_LINKS);
            boolean valid = share.equals("rw") && placeable && size <= MAX_FILE && flags < 4;
            if (!valid) throw new Finding("an upload that must be refused was accepted");
            int index = SAME_AS[name];
            String key = index + "/" + size;
            long before = sentBefore.getOrDefault(key, 0L);
            if ((flags & Messages.FLAG_RESUME) == 0 && offset != 0) throw new Finding("UPLOAD_OK with offset " + offset + " without RESUME");
            boolean unknown = unknownPartials && !settled.contains(key);
            if (offset > size || (offset > before && !unknown)) {
                throw new Finding("UPLOAD_OK with offset " + offset + " when at most " + Math.min(before, size) + " bytes can be held");
            }
            uploading = true;
            uploadName = index;
            uploadSize = size;
            uploadPosition = offset;
            uploadTainted = offset > 0 && (unknown || tainted.contains(key));
            if (offset == 0) {
                tainted.remove(key);
                settled.add(key);
            }
            sentBefore.remove(key);
        }

        private void data(int how, boolean corrupt) {
            long remaining = uploading ? Math.max(0, uploadSize - uploadPosition) : 0;
            long length = switch (how) {
                case 0 -> 1;
                case 1 -> 100;
                case 2 -> 4096;
                case 3 -> Frames.MAX_PAYLOAD;
                case 4 -> remaining;
                case 5 -> remaining + 1;
                default -> 0;
            };
            if (how == 4 && remaining == 0) return; // nothing left to send
            if (how < 4 && uploading) length = Math.min(length, Math.max(remaining, 1));
            length = Math.min(length, Frames.MAX_PAYLOAD);
            if (!uploading) {
                trace.add("DATA " + length + " with no upload open");
                inStep = false;
                send(FrameType.DATA, new byte[(int) length]);
                return;
            }
            trace.add("DATA " + length + (corrupt ? " corrupted" : ""));
            byte[] bytes = content(uploadName, uploadPosition, (int) length);
            if (corrupt && length > 0) {
                bytes[(int) (length / 2)] ^= 0x55;
                uploadTainted = true;
            }
            if (length == 0 || length > remaining) uploadTainted = true; // a frame the server must refuse: nothing after it may be stored
            send(FrameType.DATA, bytes);
            uploadPosition += length;
        }

        private void end(boolean wrongDigest) {
            byte[] digest;
            if (uploading && !wrongDigest) {
                digest = digest(content(uploadName, (int) uploadSize));
            } else {
                digest = new byte[32];
                new Random(at * 31L + data.length).nextBytes(digest);
            }
            vouched.add(HexFormat.of().formatHex(digest));
            trace.add("END" + (wrongDigest ? " with a wrong digest" : "") + (uploading ? "" : " with no upload open"));
            boolean was = uploading, complete = uploading && uploadPosition == uploadSize && !uploadTainted && !wrongDigest;
            uploading = false;
            if (!was) inStep = false;
            send(FrameType.END, digest);
            if (!was) return;
            Reply reply = answerTo("END", FrameType.OK);
            if (inStep && !reply.closed() && reply.type() == FrameType.OK && !complete) {
                throw new Finding("the server confirmed an upload that was incomplete, corrupted, or ended with the wrong digest");
            }
            if (inStep && complete && (reply.closed() || reply.type() != FrameType.OK)) {
                throw new Finding("a complete, correct upload was not confirmed");
            }
        }

        private void download(String share, int name, long offset) {
            interrupted();
            trace.add("DOWNLOAD " + share + "/" + show(NAMES[name]) + " from " + offset);
            send(FrameType.DOWNLOAD, new Download(share, NAMES[name], offset).encode());
            Reply reply = answerTo("DOWNLOAD", FrameType.DOWNLOAD_OK);
            if (reply.closed() || reply.type() != FrameType.DOWNLOAD_OK) return;
            if (!inStep) return;
            DownloadOk ok;
            try {
                ok = DownloadOk.parse(reply.payload());
            } catch (ProtocolException e) {
                throw new Finding("a DOWNLOAD_OK that does not parse: " + e.getMessage());
            }
            if (!share.equals("rw") && !share.equals("ro")) throw new Finding("a download from " + share + " was accepted");
            if (offset < 0 || offset > ok.size()) throw new Finding("a download from offset " + offset + " of a " + ok.size() + "-byte file was accepted");
            MessageDigest received = sha();
            long count = 0;
            while (true) {
                Reply frame = await("the rest of a download");
                if (frame.closed()) throw new Finding("the connection closed in the middle of a download that was not interrupted");
                if (frame.type() == FrameType.DATA) {
                    if (frame.payload().length == 0) throw new Finding("an empty DATA frame");
                    received.update(frame.payload());
                    count += frame.payload().length;
                    if (count > ok.size() - offset) throw new Finding("more download data than the size announced");
                } else if (frame.type() == FrameType.END) {
                    if (count != ok.size() - offset) {
                        throw new Finding("a download of " + (ok.size() - offset) + " bytes delivered " + count);
                    }
                    String theirs = HexFormat.of().formatHex(frame.payload());
                    if (frame.payload().length != 32) throw new Finding("END with " + frame.payload().length + " bytes");
                    if (offset == 0 && !theirs.equals(HexFormat.of().formatHex(received.digest()))) {
                        throw new Finding("the digest in END is not the digest of the data sent");
                    }
                    if (!vouched.contains(theirs) && !seedHashes.contains(theirs)) {
                        throw new Finding("a download of content nobody uploaded: digest " + theirs);
                    }
                    return;
                } else if (frame.type() == FrameType.ERROR) {
                    return; // the file changed or could not be read: allowed, and the model stays in step
                } else {
                    throw new Finding(frame.type() + " in the middle of a download");
                }
            }
        }

        private void list(String share, String folder, int after, int limit) {
            interrupted();
            String from = after == VALID_NAMES ? "" : NAMES[after];
            trace.add("LIST " + share + "/" + show(folder) + " after " + show(from) + " limit " + limit);
            send(FrameType.LIST, new ListRequest(share, folder, from, limit).encode());
            Reply reply = answerTo("LIST", FrameType.LIST_PAGE);
            if (reply.closed() || reply.type() != FrameType.LIST_PAGE || !inStep) return;
            ListPage page;
            try {
                page = ListPage.parse(reply.payload());
            } catch (ProtocolException e) {
                throw new Finding("a LIST_PAGE that does not parse: " + e.getMessage());
            }
            if (!share.equals("rw") && !share.equals("ro")) throw new Finding("a listing of " + share + " was given");
            if (limit > 0 && page.files().size() > limit) throw new Finding("a page of " + page.files().size() + " entries for a limit of " + limit);
            for (FileEntry entry : page.files()) {
                if (!Arrays.asList(NAMES).subList(0, VALID_NAMES).contains(entry.name())) {
                    throw new Finding("a listing shows " + show(entry.name()) + ", which nobody could have stored");
                }
                if (entry.size() > MAX_FILE) throw new Finding("a listing shows a file of " + entry.size() + " bytes");
            }
        }

        private void shares() {
            interrupted();
            trace.add("LIST_SHARES");
            send(FrameType.LIST_SHARES, new byte[0]);
            Reply reply = answerTo("LIST_SHARES", FrameType.SHARES);
            if (reply.closed() || reply.type() != FrameType.SHARES || !inStep) return;
            try {
                List<String> seen = new ArrayList<>();
                for (ShareEntry entry : Shares.parse(reply.payload()).shares()) {
                    seen.add(entry.name() + ":" + entry.access());
                }
                if (!seen.equals(List.of("ro:1", "rw:2"))) throw new Finding("alice was shown the shares " + seen);
            } catch (ProtocolException e) {
                throw new Finding("a SHARES frame that does not parse: " + e.getMessage());
            }
        }

        /** A frame of the input's own bytes. After it the model no longer pairs answers with requests. */
        private void raw(int type, int length) {
            byte[] frame = new byte[Frames.HEADER_BYTES + length];
            frame[0] = (byte) type;
            frame[4] = (byte) length;
            for (int i = 0; i < length; i++) frame[Frames.HEADER_BYTES + i] = (byte) next();
            trace.add("raw " + HexFormat.of().formatHex(frame));
            if (type == FrameType.END.code && length == 32) {
                vouched.add(HexFormat.of().formatHex(frame, Frames.HEADER_BYTES, frame.length));
            }
            if (uploading) leftBehind();
            unknownPartials = true;
            settled.clear();
            inStep = false;
            sendRaw(frame);
        }

        // -------------------------------------------------------------- the state on disk

        /** The bytes stored in a folder of the share and under it, each entry checked on the way. */
        private long stored(Path folder, String path) throws IOException {
            long used = 0;
            try (var entries = Files.newDirectoryStream(folder)) {
                for (Path entry : entries) {
                    String name = entry.getFileName().toString(), shown = path + name;
                    if (path.isEmpty() && name.equals(".portus-staging") && Files.isDirectory(entry, LinkOption.NOFOLLOW_LINKS)) continue;
                    if (!Arrays.asList(NAMES).subList(0, VALID_NAMES).contains(name)) {
                        throw new Finding("the share holds " + show(shown) + ", which is not under a valid name");
                    }
                    if (Files.isDirectory(entry, LinkOption.NOFOLLOW_LINKS)) {
                        used += stored(entry, shown + "/");
                        continue;
                    }
                    if (!Files.isRegularFile(entry, LinkOption.NOFOLLOW_LINKS)) throw new Finding("the share holds " + show(shown) + ", which is neither a file nor a folder");
                    byte[] bytes = Files.readAllBytes(entry);
                    used += bytes.length;
                    if (!vouched.contains(sha256(bytes))) {
                        throw new Finding("the share holds " + show(shown) + " (" + bytes.length + " bytes) with a digest no END frame carried");
                    }
                }
            }
            return used;
        }

        private void reset() throws IOException {
            if (!Files.isDirectory(rw)) return;
            Files.walkFileTree(rw, new SimpleFileVisitor<>() {
                @Override
                public FileVisitResult visitFile(Path file, BasicFileAttributes attributes) throws IOException {
                    Files.delete(file);
                    return FileVisitResult.CONTINUE;
                }

                @Override
                public FileVisitResult postVisitDirectory(Path directory, IOException e) throws IOException {
                    if (e != null) throw e;
                    if (!directory.equals(rw) && !directory.equals(rw.resolve(".portus-staging"))) Files.delete(directory);
                    return FileVisitResult.CONTINUE;
                }
            });
        }

        private void afterwards() throws IOException {
            for (String line : serverLog) {
                if (line.contains("INTERNAL_ERROR") || line.contains("ALERT")) throw new Finding("the server logged: " + line);
            }
            long used = stored(rw, "");
            Path staging = rw.resolve(".portus-staging");
            if (Files.isDirectory(staging)) {
                try (var entries = Files.newDirectoryStream(staging)) {
                    for (Path entry : entries) {
                        String[] parts = entry.getFileName().toString().split("\\.");
                        if (parts.length != 3 || !parts[2].equals("part")) throw new Finding("the staging folder holds " + entry.getFileName());
                        long declared = Long.parseLong(parts[1]);
                        if (Files.size(entry) > declared) throw new Finding("a partial upload is larger than the size it reserved");
                    }
                }
            }
            if (used > CAPACITY) throw new Finding("the files stored add up to " + used + " bytes in a share of " + CAPACITY);
            try (var entries = Files.list(root)) {
                List<String> names = entries.map(p -> p.getFileName().toString()).sorted().toList();
                if (!names.equals(List.of("audit.log", "authorized_keys", "other", "ro", "rw"))) throw new Finding("outside the shares there is now: " + names);
            }
            for (Path share : List.of(ro, other)) {
                try (var entries = Files.list(share)) {
                    List<String> names = entries.map(p -> p.getFileName().toString()).filter(n -> !n.equals(".portus-staging")).toList();
                    if (!names.equals(List.of("a"))) throw new Finding(share.getFileName() + " now holds " + names);
                }
            }
            if (!Arrays.equals(Files.readAllBytes(ro.resolve("a")), roSeed)) throw new Finding("the read-only share's file was changed");
            if (!Arrays.equals(Files.readAllBytes(other.resolve("a")), otherSeed)) throw new Finding("another user's file was changed");
            if (++inputs % 500 == 0) verifyAudit();
        }
    }

    private static void verifyAudit() throws IOException {
        AuditLog.Verdict verdict = AuditLog.verify(auditFile);
        if (!verdict.intact()) throw new Finding("the audit log no longer verifies: " + verdict.problem());
    }

    private static MessageDigest sha() {
        try {
            return MessageDigest.getInstance("SHA-256");
        } catch (java.security.NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    private static byte[] digest(byte[] bytes) {
        return sha().digest(bytes);
    }

    private static String sha256(byte[] bytes) {
        return HexFormat.of().formatHex(digest(bytes));
    }

    // ------------------------------------------------------------------ smoke run and seeds

    /** Sequences that reach the states worth starting from: whole transfers, resumes, refusals. */
    static List<byte[]> seeds() {
        List<byte[]> seeds = new ArrayList<>();
        // op 3 = whole upload (share, name, size, flags); 4 = download (share, name, offset)
        seeds.add(bytes(3, 0, 0, 3, 0, 4, 0, 0, 0));                         // upload a (4096), download it
        seeds.add(bytes(3, 0, 0, 5, 0, 4, 0, 0, 2, 4, 0, 0, 4));             // 64 KiB, download from 1 and from 4096
        seeds.add(bytes(0, 0, 1, 4, 2, 1, 2, 0, 10, 0, 0, 1, 4, 2, 1, 4, 0, 2, 0, 4, 0, 1, 0)); // b: part, drop, resume, finish, download
        seeds.add(bytes(0, 0, 0, 3, 0, 1, 2, 3, 1, 4, 0, 2, 0));             // a corrupted chunk, right digest
        seeds.add(bytes(0, 0, 0, 3, 0, 1, 4, 0, 2, 3));                      // right data, wrong digest
        seeds.add(bytes(3, 0, 0, 4, 0, 3, 0, 1, 4, 0, 3, 0, 2, 4, 0, 9));    // three 40,000-byte files into 96 KiB, then shares
        seeds.add(bytes(3, 0, 0, 2, 0, 6, 0, 0, 1, 1, 5, 0, 1, 0, 7, 0, 1, 4, 0)); // upload, rename over, delete, list
        seeds.add(bytes(11, 0, 0, 3, 0, 8, 2, 0, 7, 0, 0, 0, 4, 3, 5, 0, 0, 0, 5, 0, 0, 1, 7, 0, 1, 4, 3)); // folder a, a/b, list a, delete without and with RECURSIVE
        seeds.add(bytes(3, 0, 0, 2, 0, 3, 0, 0, 2, 0, 3, 0, 0, 2, 1));       // exists without and with OVERWRITE
        seeds.add(bytes(0, 0, 0, 3, 0, 8));                                  // a request in the middle of an upload
        seeds.add(bytes(0, 0, 0, 3, 0, 1, 5, 0));                            // more data than declared
        seeds.add(bytes(4, 3, 0, 0, 4, 4, 0, 0, 4, 5, 0, 0, 3, 3, 0, 2, 0)); // read ro, other, nope; write to ro
        seeds.add(bytes(3, 0, 7, 2, 0, 3, 0, 8, 2, 0, 3, 0, 9, 2, 0, 3, 0, 6, 2, 0)); // names that must be refused
        seeds.add(bytes(0, 0, 2, 4, 2, 1, 2, 0, 10, 0, 0, 2, 4, 0, 1, 4, 0, 2, 0)); // resume offered, upload restarted without RESUME
        seeds.add(bytes(12, 0x35, 32, 1, 2, 3));                             // raw frames
        seeds.add(bytes(0, 0, 0, 3, 2, 12, 0x34, 5, 9, 9, 9, 9, 9, 10, 0, 0, 0, 3, 2, 1, 4, 0, 2, 0)); // raw data into a partial, then resume
        seeds.add(bytes(12, 0x20, 0, 10, 0, 0, 1, 4, 2, 1, 2, 0, 10, 0, 0, 1, 4, 2, 1, 4, 0, 2, 0)); // a raw frame, then b: part, drop, resume, finish
        return seeds;
    }

    private static byte[] bytes(int... values) {
        byte[] out = new byte[values.length];
        for (int i = 0; i < values.length; i++) out[i] = (byte) values[i];
        return out;
    }

    /**
     * {@code ServerStateFuzzer [count] [seed]}: the seeds, then {@code count} inputs made by
     * mutating them and from random bytes. {@code --write-seeds DIR} writes the seeds as a
     * starting corpus for Jazzer.
     */
    public static void main(String[] args) throws IOException {
        if (args.length == 2 && args[0].equals("--write-seeds")) {
            Path directory = Files.createDirectories(Path.of(args[1]));
            int n = 0;
            for (byte[] seed : seeds()) Files.write(directory.resolve("seed-" + n++), seed);
            return;
        }
        int count = args.length > 0 ? Integer.parseInt(args[0]) : 400;
        long seed = args.length > 1 ? Long.parseLong(args[1]) : 1;
        Random random = new Random(seed);
        List<byte[]> seeds = seeds();
        long started = System.nanoTime();
        int played = 0;
        try {
            for (byte[] input : seeds) {
                fuzzerTestOneInput(input);
                played++;
            }
            for (int i = 0; i < count; i++) {
                byte[] input;
                if (i % 3 == 0) {
                    input = new byte[random.nextInt(60)];
                    random.nextBytes(input);
                } else {
                    byte[] a = seeds.get(random.nextInt(seeds.size())), b = seeds.get(random.nextInt(seeds.size()));
                    java.io.ByteArrayOutputStream joined = new java.io.ByteArrayOutputStream();
                    joined.write(a, 0, random.nextInt(a.length + 1));
                    joined.write(b);
                    input = joined.toByteArray();
                    for (int flips = random.nextInt(3); flips > 0 && input.length > 0; flips--) {
                        input[random.nextInt(input.length)] = (byte) random.nextInt(13);
                    }
                }
                fuzzerTestOneInput(input);
                played++;
            }
            verifyAudit();
        } catch (AssertionError finding) {
            System.out.println("  FAIL after " + played + " inputs: " + finding.getMessage());
            System.exit(1);
        }
        System.out.printf("  server state machine: %d inputs, no finding (%d ms)%n", played, (System.nanoTime() - started) / 1_000_000);
        System.exit(0);
    }
}
