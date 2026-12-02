package portus.cli;

import portus.protocol.Failures;
import portus.protocol.SafeText;
import portus.protocol.tls.Identity;
import portus.protocol.tls.KnownServers;
import portus.protocol.tls.TlsClient;
import portus.protocol.ClientPool;
import portus.protocol.Messages.FileEntry;
import portus.protocol.Messages.ShareEntry;
import portus.protocol.Names;
import portus.protocol.Progress;
import portus.protocol.Refusals;
import portus.protocol.RequestFailedException;
import portus.protocol.Client;
import portus.protocol.ErrorCode;

import java.io.BufferedReader;
import java.io.Console;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.ConcurrentLinkedQueue;
import java.util.concurrent.atomic.AtomicLong;

/**
 * The command-line client.
 *
 * <pre>
 * portus --key=FILE [--passphrase-file=FILE] [--known-servers=FILE] [--expect-fingerprint=SHA256:…]
 *        [--connections=N] (host port | portus://HOST:PORT#SHA256:…) [command …]
 * portus [--known-servers=FILE] --forget host port
 *
 *   shares                               the shares this key may use
 *   ls SHARE [FOLDER]                    the files and folders in a share, or in a folder of it
 *   get SHARE PATH [LOCAL] [--overwrite] [--no-resume]
 *   put SHARE LOCAL [PATH] [--overwrite] [--no-resume]
 *   mkdir SHARE PATH
 *   rm SHARE PATH [-r]                   -r: a folder with everything in it
 *   mv SHARE OLD NEW [--overwrite]       renames, and moves between folders
 * </pre>
 *
 * A pairing code, {@code portus://…}, which the server prints when it starts, stands for host
 * and port and trusts the key it names from the first connection. {@code --forget} removes a
 * server's trusted key, after that key was replaced on purpose; the next connection asks again.
 *
 * A path names a file or folder inside a share, its folders separated by {@code /}:
 * {@code Shows/Firefly (2002)/e01.mkv}.
 *
 * With a command it runs that command and exits: 0 if it worked, 1 if it failed, 2 if it was
 * mistyped. With none it reads commands from the terminal; there {@code get} and {@code put}
 * run in the background on connections of their own, so listing and the other commands keep
 * working during a transfer, and {@code jobs}, {@code wait} and {@code quit} manage them.
 *
 * <p>Everything a server sends that is printed (share names, file names) goes through
 * {@link SafeText#escape}: a name is a server's choice, and this is a terminal.
 */
public final class Cli {
    private static final DateTimeFormatter TIME = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm").withZone(ZoneOffset.UTC);

    private final ClientPool pool;
    private final PrintStream out;
    private final Path directory;
    /** True when progress may be drawn over itself on a terminal. */
    private final boolean terminal;
    private final List<Job> jobs = new ArrayList<>();
    private final ConcurrentLinkedQueue<String> finished = new ConcurrentLinkedQueue<>();

    /** A transfer running in the background of an interactive session. */
    private static final class Job {
        final int number;
        final String what;
        final AtomicLong done = new AtomicLong(), total = new AtomicLong(-1);
        volatile String result; // null while running
        volatile boolean failed;
        Thread thread;

        Job(int number, String what) {
            this.number = number;
            this.what = what;
        }
    }

    /** Wrong arguments: answered with the usage line. */
    private static final class Usage extends Exception {
        Usage(String line) {
            super(line);
        }
    }

    /**
     * @param directory where relative local paths start
     * @param terminal  whether {@code out} is a terminal a progress line can be redrawn on
     */
    public Cli(ClientPool pool, PrintStream out, Path directory, boolean terminal) {
        this.pool = pool;
        this.out = out;
        this.directory = directory;
        this.terminal = terminal;
    }

    // ------------------------------------------------------------------ one command

    /** Runs one command to its end. Returns the exit status: 0 done, 1 failed, 2 mistyped. */
    public int run(List<String> words) {
        return run(words, false);
    }

    private int run(List<String> typed, boolean background) {
        List<String> words = new ArrayList<>(typed);
        boolean overwrite = words.remove("--overwrite"), noResume = words.remove("--no-resume");
        boolean recursive = words.remove("-r") | words.remove("--recursive");
        String command = words.isEmpty() ? "" : words.get(0);
        try {
            for (String word : words) {
                if (word.startsWith("--")) throw new Usage("unknown option " + word);
            }
            if (words.size() > 1 && !command.equals("shares") && words.get(1).contains("/")) {
                // A share's name can't hold '/', and "share/folder" is what people type first.
                String share = words.get(1).substring(0, words.get(1).indexOf('/'));
                String rest = words.get(1).substring(share.length() + 1);
                throw new Usage("A share's name has no '/': the path goes after the share, as in: " + command + " "
                        + SafeText.escape(share) + " " + SafeText.escape(rest));
            }
            switch (command) {
                case "shares" -> {
                    need(words, 1, 1, "shares");
                    for (ShareEntry share : pool.run(Client::listShares)) {
                        out.printf("%-10s  %s%s%n", share.access() == 1 ? "read-only" : "read-write", SafeText.escape(share.name()),
                                share.capacity() > 0 ? "  (" + share.used() + " of " + share.capacity() + " bytes used)" : "");
                    }
                }
                case "ls" -> {
                    need(words, 2, 3, "ls SHARE [FOLDER]");
                    String folder = words.size() > 2 ? trimmed(words.get(2)) : "";
                    for (FileEntry entry : pool.run(client -> client.listAll(words.get(1), folder))) {
                        out.printf("%14s  %s  %s%n", entry.folder() ? "folder" : String.valueOf(entry.size()),
                                TIME.format(Instant.ofEpochMilli(entry.modifiedMillis())),
                                SafeText.escape(entry.name()) + (entry.folder() ? "/" : ""));
                    }
                }
                case "mkdir" -> {
                    need(words, 3, 3, "mkdir SHARE PATH");
                    String path = trimmed(words.get(2));
                    pool.run(client -> {
                        client.mkdir(words.get(1), path);
                        return null;
                    });
                    out.println("Made the folder " + shown(words.get(1), path));
                }
                case "rm" -> {
                    need(words, 3, 3, "rm SHARE PATH [-r]");
                    String path = trimmed(words.get(2));
                    pool.run(client -> {
                        client.delete(words.get(1), path, recursive);
                        return null;
                    });
                    out.println("Deleted " + shown(words.get(1), path) + (recursive ? " and everything in it" : ""));
                }
                case "mv" -> {
                    need(words, 4, 4, "mv SHARE OLD NEW [--overwrite]");
                    String from = trimmed(words.get(2)), to = trimmed(words.get(3));
                    pool.run(client -> {
                        client.rename(words.get(1), from, to, overwrite);
                        return null;
                    });
                    out.println((Names.parentPath(from).equals(Names.parentPath(to)) ? "Renamed " : "Moved ")
                            + shown(words.get(1), from) + " to " + SafeText.escape(to));
                }
                case "get" -> {
                    need(words, 3, 4, "get SHARE PATH [LOCAL] [--overwrite] [--no-resume]");
                    String share = words.get(1), name = words.get(2);
                    Path target = localTarget(name, words.size() > 3 ? words.get(3) : null);
                    // The same rule as on the server: nothing is replaced unless asked.
                    if (Files.exists(target, LinkOption.NOFOLLOW_LINKS) && !overwrite) {
                        throw new IOException(target + " exists here; add --overwrite to replace it");
                    }
                    transfer(background, "get " + shown(share, name), (client, progress) -> {
                        Client.Downloaded got = client.download(share, name, target, !noResume, progress);
                        return "Downloaded " + shown(share, name) + " to " + target + " (" + got.size() + " bytes"
                                + (got.resumedFrom() > 0 ? ", resumed at " + got.resumedFrom() : "") + "), SHA-256 verified";
                    });
                }
                case "put" -> {
                    need(words, 3, 4, "put SHARE LOCAL [PATH] [--overwrite] [--no-resume]");
                    String share = words.get(1);
                    Path source = directory.resolve(words.get(2));
                    if (!Files.isRegularFile(source)) throw new IOException(source + " is not a file here");
                    String name = words.size() > 3 ? words.get(3) : source.getFileName().toString();
                    transfer(background, "put " + shown(share, name), (client, progress) -> {
                        long resumedAt = client.upload(share, name, source, overwrite, !noResume, progress);
                        return "Uploaded " + source + " as " + shown(share, name) + " (" + Files.size(source) + " bytes"
                                + (resumedAt > 0 ? ", resumed at " + resumedAt : "") + ")";
                    });
                }
                default -> throw new Usage(command.isEmpty() ? "no command" : "unknown command " + SafeText.escape(command));
            }
            return 0;
        } catch (Usage usage) {
            out.println(usage.getMessage().startsWith("unknown") || usage.getMessage().equals("no command")
                    ? usage.getMessage() + ". Commands: shares, ls, get, put, mkdir, rm, mv"
                    : usage.getMessage().startsWith("A share") ? usage.getMessage() : "Usage: " + usage.getMessage());
            return 2;
        } catch (IOException e) {
            out.println(explain(e));
            return 1;
        } catch (java.nio.file.InvalidPathException e) {
            out.println("Failed: that is not a path this system can use (" + SafeText.escape(String.valueOf(e.getReason())) + ")");
            return 1;
        }
    }

    private static void need(List<String> words, int least, int most, String usage) throws Usage {
        if (words.size() < least || words.size() > most) throw new Usage(usage);
    }

    /** A folder typed with a slash at the end, as a shell completes it, is the same folder. */
    private static String trimmed(String path) {
        return path.length() > 1 && path.endsWith("/") ? path.substring(0, path.length() - 1) : path;
    }

    private static String shown(String share, String name) {
        return SafeText.escape(share) + "/" + SafeText.escape(name);
    }

    /**
     * Where a download goes. Without a local path it takes the file's own name (the last
     * segment of its path) in the working folder, and only if that name is one a server could
     * legitimately hold: a name with a separator or a leading dot is never turned into a local path.
     */
    private Path localTarget(String name, String local) throws IOException {
        if (local != null) {
            Path given = directory.resolve(local);
            if (!Files.isDirectory(given)) return given;
            return given.resolve(safeLocalName(name));
        }
        return directory.resolve(safeLocalName(name));
    }

    private static String safeLocalName(String path) throws IOException {
        String normalized = Names.normalize(Names.lastSegment(path));
        String why = Names.whyInvalidHere(normalized, Names.MAX_WIRE_BYTES); // with Windows' rules on Windows
        if (why != null) throw new IOException(SafeText.escape(path) + " can't be used as a local file name (" + why + "); give one");
        return normalized;
    }

    // ------------------------------------------------------------------ transfers

    private interface Transfer {
        String run(Client client, Progress progress) throws IOException;
    }

    private void transfer(boolean background, String what, Transfer transfer) throws IOException {
        if (!background) {
            long[] lastPercent = {-1};
            Progress progress = !terminal ? Progress.NONE : (done, total) -> {
                long percent = total == 0 ? 100 : done * 100 / total;
                if (percent != lastPercent[0]) {
                    lastPercent[0] = percent;
                    out.print("\r" + percent + "%");
                    out.flush();
                }
            };
            try {
                String result = pool.run(client -> transfer.run(client, progress));
                if (terminal) out.print("\r");
                out.println(result);
            } catch (IOException e) {
                if (terminal && lastPercent[0] >= 0) out.println();
                throw e;
            }
            return;
        }
        Job job;
        synchronized (jobs) {
            job = new Job(jobs.size() + 1, what);
            jobs.add(job);
        }
        out.println("[" + job.number + "] started: " + what);
        job.thread = Thread.ofVirtual().start(() -> {
            try {
                job.result = pool.run(client -> transfer.run(client, (done, total) -> {
                    job.done.set(done);
                    job.total.set(total);
                }));
            } catch (IOException | RuntimeException e) {
                job.failed = true;
                job.result = explain(e);
            }
            finished.add("[" + job.number + "] " + (job.failed ? "FAILED: " + what + ": " : "") + job.result);
        });
    }

    /** What went wrong, in words for the person who typed the command. */
    public static String explain(Throwable failure) {
        if (failure instanceof RequestFailedException refused) {
            ErrorCode error = refused.error;
            String reason = error == null ? "the server answered an error this client doesn't know (" + refused.getMessage() + ")"
                    : error == ErrorCode.ALREADY_EXISTS ? "something with that name exists (put and mv replace a file with --overwrite)"
                    : error == ErrorCode.FOLDER_NOT_EMPTY ? "the folder isn't empty; add -r to delete it with everything in it"
                    : Refusals.reason(error);
            return "Refused: " + reason + (refused.fatal ? " (the server closed the connection)" : "");
        }
        return "Failed: " + Failures.describe(failure);
    }

    // ------------------------------------------------------------------ interactive

    /** Reads commands until {@code quit} or the end of input, then waits for running transfers. */
    public void interact(BufferedReader in) throws IOException {
        while (true) {
            announceFinished();
            out.print("> ");
            out.flush();
            String line = in.readLine();
            if (line == null) break;
            List<String> words;
            try {
                words = words(line);
            } catch (IllegalArgumentException e) {
                out.println(e.getMessage());
                continue;
            }
            if (words.isEmpty()) continue;
            switch (words.get(0)) {
                case "quit", "exit" -> {
                    waitForJobs();
                    return;
                }
                case "jobs" -> showJobs();
                case "wait" -> waitForJobs();
                case "help" -> out.println("shares | ls SHARE [FOLDER] | get SHARE PATH [LOCAL] | put SHARE LOCAL [PATH] | mkdir SHARE PATH"
                        + " | rm SHARE PATH [-r] | mv SHARE OLD NEW | jobs | wait | quit    options: --overwrite --no-resume");
                default -> run(words, true);
            }
        }
        waitForJobs();
    }

    private void announceFinished() {
        for (String line; (line = finished.poll()) != null; ) out.println(line);
    }

    private void showJobs() {
        announceFinished();
        synchronized (jobs) {
            boolean any = false;
            for (Job job : jobs) {
                if (job.result != null) continue;
                any = true;
                long total = job.total.get();
                out.println("[" + job.number + "] " + job.what + (total > 0 ? "  " + job.done.get() * 100 / total + "%" : "  starting"));
            }
            if (!any) out.println("No transfers are running.");
        }
    }

    private void waitForJobs() {
        List<Job> running;
        synchronized (jobs) {
            running = jobs.stream().filter(job -> job.result == null).toList();
        }
        if (!running.isEmpty()) {
            out.println("Waiting for " + running.size() + (running.size() == 1 ? " transfer" : " transfers")
                    + ". Interrupting stops them; they resume from where they stopped next time.");
        }
        for (Job job : running) {
            try {
                job.thread.join();
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                return;
            }
        }
        announceFinished();
    }

    /** Splits a line into words. Double quotes keep spaces; a backslash takes the next character as it is. */
    public static List<String> words(String line) {
        List<String> words = new ArrayList<>();
        StringBuilder word = new StringBuilder();
        boolean quoted = false, any = false;
        for (int i = 0; i < line.length(); i++) {
            char c = line.charAt(i);
            if (c == '\\' && i + 1 < line.length()) {
                word.append(line.charAt(++i));
                any = true;
            } else if (c == '"') {
                quoted = !quoted;
                any = true;
            } else if (Character.isWhitespace(c) && !quoted) {
                if (any) words.add(word.toString());
                word.setLength(0);
                any = false;
            } else {
                word.append(c);
                any = true;
            }
        }
        if (quoted) throw new IllegalArgumentException("a quote is not closed");
        if (any) words.add(word.toString());
        return words;
    }

    // ------------------------------------------------------------------ the program

    public static void main(String[] args) {
        BufferedReader keyboard = new BufferedReader(new InputStreamReader(System.in, StandardCharsets.UTF_8));
        System.exit(start(args, keyboard, System.out, System.console() != null, Path.of("").toAbsolutePath()));
    }

    /**
     * The whole program, without the process around it.
     *
     * @param terminal whether a person is at {@code keyboard} and {@code out}: only then may
     *                 questions be asked and progress be redrawn
     */
    public static int start(String[] args, BufferedReader keyboard, PrintStream out, boolean terminal, Path directory) {
        Path key = null, passphraseFile = null;
        Path knownFile = KnownServers.defaultFile();
        String expected = null;
        int connections = 4;
        boolean forget = false;
        List<String> positional = new ArrayList<>();
        for (String arg : args) {
            if (positional.size() == 0 && portus.protocol.tls.Pairing.looksLike(arg)) {
                portus.protocol.tls.Pairing pairing;
                try {
                    pairing = portus.protocol.tls.Pairing.parse(arg);
                } catch (IllegalArgumentException e) {
                    out.println(Failures.describe(e));
                    return 2;
                }
                if (expected != null && !expected.equals(pairing.fingerprint())) {
                    out.println("--expect-fingerprint and the pairing code name different keys");
                    return 2;
                }
                expected = pairing.fingerprint();
                positional.add(pairing.host());
                positional.add(String.valueOf(pairing.port()));
            }
            else if (positional.size() >= 2) positional.add(arg); // after host and port, everything is the command
            else if (arg.startsWith("--key=")) key = Path.of(arg.substring(6));
            else if (arg.startsWith("--passphrase-file=")) passphraseFile = Path.of(arg.substring(18));
            else if (arg.startsWith("--known-servers=")) knownFile = Path.of(arg.substring(16));
            else if (arg.startsWith("--expect-fingerprint=")) expected = arg.substring(21);
            else if (arg.matches("--connections=[1-8]")) connections = Integer.parseInt(arg.substring(14));
            else if (arg.equals("--forget")) forget = true;
            else if (arg.startsWith("--")) {
                out.println("Unknown option " + SafeText.escape(arg));
                return 2;
            }
            else positional.add(arg);
        }
        if (forget) {
            if (positional.size() != 2 || !positional.get(1).matches("\\d{1,5}")) {
                out.println("Usage: portus [--known-servers=FILE] --forget host port");
                return 2;
            }
            return forget(knownFile, positional.get(0), Integer.parseInt(positional.get(1)), out);
        }
        if (key == null || positional.size() < 2 || !positional.get(1).matches("\\d{1,5}")) {
            out.println("Usage: portus --key=FILE [--passphrase-file=FILE] [--known-servers=FILE] "
                    + "[--expect-fingerprint=SHA256:...] [--connections=1..8] (host port | portus://HOST:PORT#SHA256:...) [command ...]");
            out.println("       portus [--known-servers=FILE] --forget host port");
            return 2;
        }
        String host = positional.get(0);
        int port = Integer.parseInt(positional.get(1));
        List<String> command = positional.subList(2, positional.size());
        try {
            Identity identity = Identity.load(key, passphrase(passphraseFile, terminal));
            KnownServers known = new KnownServers(knownFile);
            TlsClient.FirstContact firstContact = firstContact(expected, terminal, keyboard, out);
            try (ClientPool pool = new ClientPool(() -> TlsClient.connect(host, port, identity, known, firstContact, 30_000), connections)) {
                // The first connection is made alone and before anything else: it is the one that
                // may ask about the server's key, and the one that learns if this key is refused.
                pool.run(Client::limits);
                Cli cli = new Cli(pool, out, directory, terminal);
                if (!command.isEmpty()) return cli.run(command);
                out.println("Connected to " + SafeText.escape(host) + ":" + port + " as " + identity.fingerprint());
                cli.interact(keyboard);
                return 0;
            }
        } catch (IOException e) {
            out.println(e instanceof RequestFailedException ? explain(e) : Failures.describe(e));
            return 1;
        }
    }

    /** {@code --forget}: removes the key trusted for one server, and says what it removed. */
    private static int forget(Path knownFile, String host, int port, PrintStream out) {
        try {
            KnownServers known = new KnownServers(knownFile);
            String recorded = known.fingerprintOf(host, port);
            if (recorded == null) {
                out.println("No key is trusted for " + SafeText.escape(host) + ":" + port + " in " + knownFile);
                return 0;
            }
            known.forget(host, port);
            out.println("Forgot " + recorded + " for " + SafeText.escape(host) + ":" + port
                    + ". The next connection shows the server's key and asks again.");
            return 0;
        } catch (IOException e) {
            out.println(Failures.describe(e));
            return 1;
        }
    }

    /**
     * Who answers the first-connection question: a fingerprint given on the command line, or a
     * person at a terminal. With neither, an unknown server is refused; a script must never
     * accept a key nobody looked at.
     */
    static TlsClient.FirstContact firstContact(String expectedFingerprint, boolean terminal, BufferedReader keyboard, PrintStream out) {
        if (expectedFingerprint != null) return (host, port, fingerprint) -> fingerprint.equals(expectedFingerprint);
        if (!terminal) return null;
        return new ConsolePrompt(keyboard, out);
    }

    private static char[] passphrase(Path file, boolean terminal) throws IOException {
        if (file != null) {
            Identity.requirePrivate(file, "passphrase file");
            return Files.readString(file, StandardCharsets.UTF_8).lines().findFirst().orElse("").toCharArray();
        }
        Console console = System.console();
        if (!terminal || console == null) throw new IOException("no terminal to ask for the key's passphrase; give --passphrase-file=FILE");
        char[] typed = console.readPassword("Passphrase for your key: ");
        if (typed == null) throw new IOException("no passphrase was entered");
        return typed;
    }
}
