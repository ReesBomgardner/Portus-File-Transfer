package portus.server;

import portus.protocol.SafeText;

import java.io.BufferedReader;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Instant;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.function.Consumer;
import java.util.function.LongSupplier;

/**
 * An append-only record of who connected and what they did, one line per event, each line
 * carrying the SHA-256 of the line before it and of its own content. Changing, removing or
 * inserting a line anywhere breaks every hash after it, which {@link #verify} reports.
 *
 * <p>What this does and doesn't give: it makes editing the middle of the log detectable. It
 * does not stop someone who can write the file from recomputing every hash after their change,
 * or from cutting lines off the end. Against that, the last hash has to be kept somewhere the
 * server can't write: {@link #verify} prints it so it can be copied out or compared.
 *
 * <p>A line is eight tab-separated fields:
 * {@code sequence, time, event, user, key, peer, detail, hash}. Text that came from a client is
 * escaped ({@link SafeText#escape}), so no field can contain a tab or a line break.
 */
public final class AuditLog implements AutoCloseable {
    static final String FIRST = "0".repeat(64);

    private final FileChannel file;
    private final LongSupplier clockMillis;
    private long sequence;
    private String previous;
    public static final long DEFAULT_ANCHOR_TIMER_MS = 60_000, DEFAULT_ANCHOR_TIMEOUT_MS = 5_000;
    /** About a megabyte of anchors held while the anchor file cannot be written. */
    private static final int MAX_PENDING_ANCHORS = 10_000;

    /** A point in the chain: after {@code sequence} entries the last hash was {@code hash}. */
    private record Head(long millis, long sequence, String hash) {
    }

    // Guarded by this log's own lock.
    private Path anchors;
    private int anchorEvery;
    private String lastAnchorDay = "";
    private long queuedSequence;

    // Guarded by anchorLock, which is never held during file I/O and never while taking the log's lock.
    private final Object anchorLock = new Object();
    private final ArrayDeque<Head> pendingAnchors = new ArrayDeque<>();
    private boolean writing;        // a write to the anchor file is in progress
    private long writingSince;      // the monotonic clock when it began
    private String lastAnchorError; // of the latest attempt; null if it succeeded
    private boolean anchorWritten;  // a write has succeeded since the last failure was seen
    private long droppedAnchors;
    private boolean closing;

    private volatile long anchorTimerMs = DEFAULT_ANCHOR_TIMER_MS, anchorTimeoutMs = DEFAULT_ANCHOR_TIMEOUT_MS;
    private volatile Consumer<String> alerts = ignored -> { };
    private volatile Thread anchorWriter, anchorTimer;
    private volatile LongSupplier monotonicNanos = System::nanoTime;

    // Only touched by anchorTick, which is serialised on timerLock.
    private final Object timerLock = new Object();
    private long lastTimed;
    private boolean failing;

    /** Opens the log, creating it private to the server's user, and continues its chain. */
    public AuditLog(Path path, LongSupplier clockMillis) throws IOException {
        this.clockMillis = clockMillis;
        Verdict existing = verify(path);
        long torn = 0;
        if (existing.tornTail()) {
            // Every complete line verifies and only the last one is cut short: what a crash or
            // a power cut in the middle of a write leaves. Recover the way a database does its
            // log: drop the partial line, and say so in the log itself. Damage anywhere
            // earlier is not this case and is still refused below.
            try (FileChannel repair = FileChannel.open(path, StandardOpenOption.WRITE)) {
                long size = repair.size();
                long keep = lengthOfCompleteLines(path);
                torn = size - keep;
                repair.truncate(keep);
                repair.force(true);
            }
            existing = verify(path);
        }
        if (!existing.intact()) {
            // Appending to a broken chain would bury the break under entries that verify
            // against each other. Refuse; the operator decides what to do with the old file.
            throw new IOException("the audit log " + path + " does not verify: " + existing.problem()
                    + ". Move it aside to start a new one.");
        }
        this.sequence = existing.entries();
        this.previous = existing.lastHash();
        if (!Files.exists(path)) {
            try {
                Files.createFile(path, PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")));
            } catch (UnsupportedOperationException notPosix) {
                Files.createFile(path);
                portus.protocol.tls.Identity.makePrivate(path); // Windows: the owner alone
            }
        }
        this.file = FileChannel.open(path, StandardOpenOption.WRITE, StandardOpenOption.APPEND);
        if (torn > 0) {
            record("RECOVERED", null, null, null, "the last entry was incomplete, as after a crash during a write; "
                    + torn + " bytes were discarded. Whatever that entry recorded is not in this log.");
        }
    }

    /** The length of the file up to and including its last line feed. */
    private static long lengthOfCompleteLines(Path path) throws IOException {
        try (FileChannel in = FileChannel.open(path, StandardOpenOption.READ)) {
            long position = in.size();
            ByteBuffer one = ByteBuffer.allocate(1);
            while (position > 0) {
                one.clear();
                in.read(one, position - 1);
                if (one.get(0) == '\n') return position;
                position--;
            }
            return 0;
        }
    }

    /**
     * Also writes the head of the chain (time, number of entries, last hash) as a line appended
     * to {@code anchorFile}: after every {@code everyEntries} entries, with the first entry of
     * each day, and every {@code timerMs} if the head has changed since the last anchor. This is
     * the only defense against entries being cut off the end, or the whole log being rewritten,
     * and it is one only if a copy of that file ends up somewhere this server's account cannot
     * rewrite. On the same disk and never copied, it proves nothing. {@link #verifyAnchors}
     * checks a log against it.
     *
     * <p>Anchors are written by their own thread, after the entry is on disk and the log's lock
     * is released: {@link #record} never waits for the anchor file. If a write fails, or has
     * not finished after {@code timeoutMs} (a write to a mount that has stopped answering can
     * block for ever, and Java cannot cancel it), {@code alerts} is told, an
     * {@code ANCHOR_FAILED} entry is recorded, and the anchors are held in memory, in order,
     * until the file can be written again. Nothing is refused or delayed in the meantime.
     */
    public void anchorTo(Path anchorFile, int everyEntries, long timerMs, long timeoutMs, Consumer<String> alerts) {
        anchorTo(anchorFile, everyEntries, timerMs, timeoutMs, alerts, System::nanoTime, true);
    }

    /**
     * As {@link #anchorTo(Path, int, long, long, Consumer)}, with the monotonic clock the timer
     * reads, in nanoseconds. With {@code timerThread} false no timer runs: whoever opened the
     * log calls {@link #anchorTick} instead. Tests do that with a clock of their own, so the
     * timer's decisions are checked without waiting on real time.
     */
    public void anchorTo(Path anchorFile, int everyEntries, long timerMs, long timeoutMs, Consumer<String> alerts,
                         LongSupplier monotonicNanos, boolean timerThread) {
        this.monotonicNanos = monotonicNanos;
        synchronized (timerLock) {
            lastTimed = monotonicNanos.getAsLong();
        }
        synchronized (this) {
            if (anchors != null) throw new IllegalStateException("this log already has an anchor file");
            this.anchors = anchorFile;
            this.anchorEvery = Math.max(1, everyEntries);
            this.queuedSequence = sequence; // what was there before is not this run's to anchor
        }
        this.anchorTimerMs = Math.max(1, timerMs);
        this.anchorTimeoutMs = Math.max(1, timeoutMs);
        this.alerts = alerts;
        anchorWriter = Thread.ofPlatform().name("audit-anchor-writer").daemon(true).start(this::writeAnchors);
        if (timerThread) anchorTimer = Thread.ofPlatform().name("audit-anchor-timer").daemon(true).start(this::watchAnchors);
    }

    /** {@link #anchorTo(Path, int, long, long, Consumer)} with the default timer and timeout, alerts to standard output. */
    public void anchorTo(Path anchorFile, int everyEntries) {
        anchorTo(anchorFile, everyEntries, DEFAULT_ANCHOR_TIMER_MS, DEFAULT_ANCHOR_TIMEOUT_MS, System.out::println);
    }

    /** Called with the log's lock held. Decides and queues; touches no file. */
    private void queueAnchorIfDue(long millis) {
        if (anchors == null) return;
        String day = Instant.ofEpochMilli(millis).toString().substring(0, 10);
        if (sequence % anchorEvery != 0 && day.equals(lastAnchorDay)) return;
        lastAnchorDay = day;
        queueAnchor(millis);
    }

    /** Called with the log's lock held. */
    private void queueAnchor(long millis) {
        queuedSequence = sequence;
        Head head = new Head(millis, sequence, previous);
        synchronized (anchorLock) {
            if (pendingAnchors.size() >= MAX_PENDING_ANCHORS) {
                pendingAnchors.removeFirst(); // the newest matter most: they cover everything before them
                droppedAnchors++;
            }
            pendingAnchors.addLast(head);
            anchorLock.notifyAll();
        }
    }

    /** The writer thread: the only code that touches the anchor file, and it holds no lock while it does. */
    private void writeAnchors() {
        while (true) {
            List<Head> batch;
            synchronized (anchorLock) {
                while (pendingAnchors.isEmpty() && !closing) {
                    try {
                        anchorLock.wait();
                    } catch (InterruptedException e) {
                        return;
                    }
                }
                if (pendingAnchors.isEmpty()) return;
                batch = new ArrayList<>(pendingAnchors); // they stay queued until they are on disk
                writing = true;
                writingSince = monotonicNanos.getAsLong();
            }
            String error = null;
            try {
                appendAnchors(anchors, batch);
            } catch (IOException | RuntimeException e) {
                error = e.getClass().getSimpleName() + (e.getMessage() == null ? "" : ": " + e.getMessage());
            }
            synchronized (anchorLock) {
                writing = false;
                lastAnchorError = error;
                if (error == null) {
                    long written = batch.get(batch.size() - 1).sequence();
                    while (!pendingAnchors.isEmpty() && pendingAnchors.peekFirst().sequence() <= written) pendingAnchors.removeFirst();
                    anchorWritten = true;
                    anchorLock.notifyAll();
                } else {
                    if (closing) return;
                    try {
                        anchorLock.wait(Math.min(anchorTimerMs, 1_000)); // then try again: the same anchors, in order
                    } catch (InterruptedException e) {
                        return;
                    }
                }
            }
        }
    }

    private static void appendAnchors(Path target, List<Head> batch) throws IOException {
        StringBuilder text = new StringBuilder();
        boolean regular = Files.isRegularFile(target);
        if (regular && endsMidLine(target)) text.append('\n'); // a write cut short earlier must not swallow this one
        for (Head head : batch) {
            text.append(Instant.ofEpochMilli(head.millis())).append('\t').append(head.sequence()).append('\t').append(head.hash()).append('\n');
        }
        ByteBuffer bytes = ByteBuffer.wrap(text.toString().getBytes(StandardCharsets.UTF_8));
        try (FileChannel out = FileChannel.open(target, StandardOpenOption.CREATE, StandardOpenOption.WRITE, StandardOpenOption.APPEND)) {
            while (bytes.hasRemaining()) out.write(bytes);
            // An anchor that is only in the page cache is lost with the power, and the log it
            // vouches for is not. Only a regular file can be forced; anything else is not a
            // supported target and gets the write alone.
            if (regular || Files.isRegularFile(target)) out.force(true);
        }
    }

    private static boolean endsMidLine(Path file) throws IOException {
        try (FileChannel in = FileChannel.open(file, StandardOpenOption.READ)) {
            long size = in.size();
            if (size == 0) return false;
            ByteBuffer last = ByteBuffer.allocate(1);
            in.read(last, size - 1);
            return last.get(0) != '\n';
        }
    }

    /** The timer thread: one {@link #anchorTick} per tick, until the log is closed. */
    private void watchAnchors() {
        long tick = Math.max(10, Math.min(1_000, Math.min(anchorTimerMs, anchorTimeoutMs) / 2));
        while (true) {
            try {
                Thread.sleep(tick);
            } catch (InterruptedException e) {
                return;
            }
            if (!anchorTick()) return;
        }
    }

    /**
     * One step of the anchor timer, at the time {@code monotonicNanos} gives now: anchors a
     * head that has moved since the last timed anchor if the period has passed, and notices
     * when the writer is failing or stuck. It reports each outage once, and its end once.
     * Returns false once the log is closing. Called by the timer thread, or by the caller of
     * {@code anchorTo(..., false)}.
     */
    public boolean anchorTick() {
        synchronized (timerLock) {
            long now = monotonicNanos.getAsLong();
            if ((now - lastTimed) / 1_000_000 >= anchorTimerMs) {
                lastTimed = now;
                synchronized (this) {
                    if (anchors != null && sequence > queuedSequence) queueAnchor(clockMillis.getAsLong());
                }
            }
            String problem;
            long dropped;
            synchronized (anchorLock) {
                if (closing) return false;
                if (writing && (now - writingSince) / 1_000_000 > anchorTimeoutMs) {
                    problem = "a write has not finished after " + anchorTimeoutMs + " ms: the file is not answering";
                } else {
                    problem = lastAnchorError;
                }
                if (problem != null) anchorWritten = false;
                dropped = droppedAnchors;
                if (problem == null && failing && !anchorWritten) return true; // not failing now, but nothing has got through yet
            }
            if (problem != null && !failing) {
                failing = true;
                String news = "audit anchors are not being written to " + anchors + " (" + problem + "). Requests are still served"
                        + " and recorded. Until this is fixed, entries removed from the end of the audit log can't be detected."
                        + " The anchors are held in memory and written, in order, when the file can be.";
                alerts.accept("ALERT: AUDIT ANCHORS ARE NOT BEING WRITTEN" + news.substring("audit anchors are not being written".length()));
                recordAnchorNews("ANCHOR_FAILED", news);
            } else if (problem == null && failing) {
                failing = false;
                String news = "audit anchors are being written to " + anchors + " again" + (dropped > 0 ? "; " + dropped
                        + " of the oldest were dropped while it could not be written (later ones cover the same entries)" : "");
                alerts.accept("" + news);
                recordAnchorNews("ANCHOR_RESUMED", news);
            }
            return true;
        }
    }

    private void recordAnchorNews(String event, String news) {
        try {
            record(event, null, null, null, news);
        } catch (IOException | RuntimeException e) {
            alerts.accept("ALERT: THE AUDIT LOG COULD NOT BE WRITTEN (" + e + "). Lost entry: " + event + " " + news);
        }
    }

    /**
     * Appends one event and forces it to disk before returning: an event is on record before
     * its effect is reported to anyone. The anchor file is never touched here.
     */
    public synchronized void record(String event, String user, String key, String peer, String detail) throws IOException {
        long number = sequence + 1;
        long now = clockMillis.getAsLong();
        String body = number + "\t" + Instant.ofEpochMilli(now) + "\t" + field(event) + "\t"
                + field(user) + "\t" + field(key) + "\t" + field(peer) + "\t" + field(detail);
        String hash = hash(previous, body);
        ByteBuffer line = ByteBuffer.wrap((body + "\t" + hash + "\n").getBytes(StandardCharsets.UTF_8));
        while (line.hasRemaining()) file.write(line);
        file.force(false);
        sequence = number;
        previous = hash;
        queueAnchorIfDue(now);
    }

    /** No tab, no line break, nothing a terminal would act on; an empty field is written as "-". */
    private static String field(String text) {
        if (text == null || text.isEmpty()) return "-";
        return SafeText.escape(text);
    }

    static String hash(String previous, String body) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            digest.update(previous.getBytes(StandardCharsets.US_ASCII));
            digest.update((byte) '\n');
            digest.update(body.getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(digest.digest());
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    /**
     * Queues an anchor for the latest entry now, if it has none yet, so a log closed on purpose
     * ends anchored rather than waiting for the next timer or count. Does nothing without an
     * anchor file.
     */
    public synchronized void anchorHead() {
        if (anchors != null && sequence > queuedSequence) queueAnchor(clockMillis.getAsLong());
    }

    /** Gives anchors still queued one timeout to reach the file, then closes the log. */
    @Override
    public void close() throws IOException {
        Thread writer = anchorWriter;
        if (writer != null) {
            synchronized (anchorLock) {
                closing = true;
                anchorLock.notifyAll();
            }
            try {
                writer.join(anchorTimeoutMs);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
            Thread timer = anchorTimer;
            if (timer != null) timer.interrupt();
            int left;
            synchronized (anchorLock) {
                left = pendingAnchors.size();
            }
            if (left > 0) alerts.accept("ALERT: " + left + " audit anchors were not written to " + anchors + " before the log was closed.");
        }
        synchronized (this) {
            file.close();
        }
    }

    // ------------------------------------------------------------------ verification

    /** {@code problem} is null when every line verifies. */
    public record Verdict(long entries, String lastHash, String problem, boolean tornTail) {
        Verdict(long entries, String lastHash, String problem) {
            this(entries, lastHash, problem, false);
        }

        public boolean intact() {
            return problem == null;
        }
    }

    /**
     * Checks a log against the anchors written by {@link #anchorTo}: at every anchored entry
     * number the log must hold that hash, and the log must reach the last anchor. Returns the
     * problem, or null. A log that verifies and matches its anchors has not been changed or
     * shortened since the last anchor, provided the anchors themselves were out of reach.
     */
    public static String verifyAnchors(Path log, Path anchorFile) throws IOException {
        java.util.Map<Long, String> expected = new java.util.TreeMap<>();
        for (String line : Files.readAllLines(anchorFile, StandardCharsets.UTF_8)) {
            String[] parts = line.split("\t");
            if (parts.length != 3 || !parts[1].matches("[0-9]{1,18}")) return "the anchor file has a line that is not an anchor: " + SafeText.escape(line);
            String earlier = expected.put(Long.parseLong(parts[1]), parts[2]);
            if (earlier != null && !earlier.equals(parts[2])) return "the anchor file holds two different hashes for entry " + parts[1];
        }
        Verdict verdict = verify(log);
        if (!verdict.intact()) return verdict.problem();
        long line = 0;
        try (BufferedReader reader = Files.newBufferedReader(log, StandardCharsets.UTF_8)) {
            for (String entry; (entry = reader.readLine()) != null; ) {
                line++;
                String anchored = expected.remove(line);
                if (anchored != null && !entry.endsWith("\t" + anchored)) {
                    return "entry " + line + " is not the one anchored: the log was rewritten from there or earlier";
                }
            }
        }
        if (!expected.isEmpty()) {
            long last = java.util.Collections.max(expected.keySet());
            return "the log has " + line + " entries but an anchor was written at entry " + last + ": entries were removed from the end";
        }
        return null;
    }

    /** Recomputes the chain from the first line. A missing file is an intact, empty log. */
    public static Verdict verify(Path path) throws IOException {
        String previous = FIRST;
        long count = 0;
        try (BufferedReader reader = Files.newBufferedReader(path, StandardCharsets.UTF_8)) {
            int c;
            StringBuilder line = new StringBuilder();
            boolean complete = true; // whether the text read so far ended with a line feed
            while ((c = reader.read()) >= 0) {
                if (c != '\n') {
                    line.append((char) c);
                    complete = false;
                    continue;
                }
                complete = true;
                count++;
                String problem = check(line.toString(), count, previous);
                if (problem != null) return new Verdict(count - 1, previous, "line " + count + ": " + problem);
                previous = line.substring(line.lastIndexOf("\t") + 1);
                line.setLength(0);
            }
            if (!complete) return new Verdict(count, previous, "line " + (count + 1) + ": incomplete (no line end)", true);
        } catch (NoSuchFileException e) {
            return new Verdict(0, FIRST, null);
        } catch (java.nio.charset.MalformedInputException e) {
            return new Verdict(count, previous, "line " + (count + 1) + ": not valid UTF-8");
        }
        return new Verdict(count, previous, null);
    }

    private static String check(String line, long expectedSequence, String previous) {
        String[] fields = line.split("\t", -1);
        if (fields.length != 8) return "expected 8 fields, found " + fields.length;
        if (!fields[0].equals(Long.toString(expectedSequence))) {
            return "sequence " + fields[0] + " where " + expectedSequence + " belongs (an entry was removed, added or reordered)";
        }
        String body = line.substring(0, line.lastIndexOf('\t'));
        if (!hash(previous, body).equals(fields[7])) return "hash does not match (this entry or an earlier one was changed)";
        return null;
    }

    /** {@code AuditLog verify FILE [EXPECTED-LAST-HASH | --anchors=FILE]}: exits 0 if intact, 1 if not. */
    public static void main(String[] args) throws IOException {
        if (args.length < 2 || !args[0].equals("verify")) {
            System.out.println("Usage: portus-audit verify FILE [EXPECTED-LAST-HASH | --anchors=ANCHOR-FILE]");
            System.exit(2);
        }
        if (args.length > 2 && args[2].startsWith("--anchors=")) {
            String problem = verifyAnchors(Path.of(args[1]), Path.of(args[2].substring("--anchors=".length())));
            if (problem != null) {
                System.out.println("NOT INTACT: " + problem);
                System.exit(1);
            }
            System.out.println("Intact, and it matches every anchor.");
            return;
        }
        Verdict verdict = verify(Path.of(args[1]));
        if (!verdict.intact()) {
            System.out.println("NOT INTACT: " + verdict.problem());
            System.out.println("The " + verdict.entries() + " entries before it verify.");
            System.exit(1);
        }
        System.out.println("Intact: " + verdict.entries() + " entries. Last hash: " + verdict.lastHash());
        if (args.length > 2 && !args[2].equalsIgnoreCase(verdict.lastHash())) {
            System.out.println("NOT INTACT: the last hash is not the one expected. Entries were removed from the end,"
                    + " or the whole log was rewritten.");
            System.exit(1);
        }
        if (args.length == 2) {
            System.out.println("Keep that hash somewhere this server can't write, and pass it next time:"
                    + " without it, entries cut off the end can't be detected.");
        }
    }
}
