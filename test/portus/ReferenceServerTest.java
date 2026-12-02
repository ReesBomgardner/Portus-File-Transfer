package portus;

import portus.TestRun.Failure;
import portus.TestRun.Skipped;
import portus.cli.Cli;
import portus.protocol.ClientPool;
import portus.protocol.Client;

import java.io.BufferedReader;
import java.io.ByteArrayOutputStream;
import java.io.FilterInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.io.PrintStream;
import java.io.StringReader;
import java.net.InetAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.text.Normalizer;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Random;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;

import static portus.TestRun.check;
import static portus.TestRun.expect;

/**
 * The Java client against {@code tools/reference-server/server.py}: a server written in Python
 * from {@code docs/protocol.md} alone, by an author who never saw this code, and which
 * records every rule of the document it sees a client break. Passing here means two readings
 * of the document agree, and that the client did nothing the other reading calls a violation.
 * The tests that only agree with this project's own server cannot show that.
 *
 * <p>Needs {@code python3}; the TLS test also needs {@code openssl}. Without them the tests
 * are reported as skipped, loudly. Run from the repository root:
 * {@code java -cp ... portus.ReferenceServerTest [name-filter]}.
 */
public final class ReferenceServerTest {
    private static final Path SERVER_PY = Path.of("tools", "reference-server", "server.py").toAbsolutePath();

    private Path root, files, library, local, record;
    private final List<Reference> started = new ArrayList<>();

    /** One running reference server. */
    private final class Reference {
        final Process process;
        final int port;
        final List<String> log = new CopyOnWriteArrayList<>();

        Reference(List<String> options) throws IOException {
            List<String> command = new ArrayList<>(List.of(TestKeys.python(), SERVER_PY.toString(), "--port", "0",
                    "--share", "files=" + files, "--share", "library=" + library + ":ro", "--record", record.toString()));
            command.addAll(options);
            process = new ProcessBuilder(command).start();
            BufferedReader out = new BufferedReader(new InputStreamReader(process.getInputStream(), StandardCharsets.UTF_8));
            String first = out.readLine();
            if (first == null || !first.startsWith("LISTENING ")) {
                throw new Failure("the reference server did not start: " + first + " "
                        + new String(process.getErrorStream().readAllBytes(), StandardCharsets.UTF_8));
            }
            port = Integer.parseInt(first.substring("LISTENING ".length()).strip());
            Thread.ofVirtual().start(() -> collect(out));
            Thread.ofVirtual().start(() -> collect(new BufferedReader(new InputStreamReader(process.getErrorStream(), StandardCharsets.UTF_8))));
            started.add(this);
        }

        private void collect(BufferedReader from) {
            try {
                for (String line; (line = from.readLine()) != null; ) log.add(line);
            } catch (IOException stopped) {
                // the server was stopped at the end of the test
            }
        }

        Client connect() throws IOException {
            Socket socket = new Socket(InetAddress.getLoopbackAddress(), port);
            socket.setSoTimeout(15_000);
            socket.setTcpNoDelay(true);
            return new Client(socket.getInputStream(), socket.getOutputStream(), socket);
        }
    }

    private Reference plain(String... misbehave) throws IOException {
        List<String> options = new ArrayList<>(List.of("--plain", "--user", "alice"));
        for (String kind : misbehave) options.addAll(List.of("--misbehave", kind));
        return new Reference(options);
    }

    /** What the server recorded against the client. */
    private List<String> recorded(String prefix) throws IOException {
        if (!Files.exists(record)) return List.of();
        return Files.readAllLines(record).stream().filter(line -> line.startsWith(prefix)).toList();
    }

    private void expectNoViolations() throws Exception {
        Thread.sleep(150); // the last connection's judgement is written as it closes
        List<String> violations = recorded("VIOLATION");
        check(violations.isEmpty(), "the reference server saw the client break the specification: " + violations);
    }

    /** A client on {@code pool} running commands; what it printed is in {@link #printed}. */
    private final ByteArrayOutputStream printed = new ByteArrayOutputStream();

    private Cli cli(ClientPool pool) {
        return new Cli(pool, new PrintStream(printed, true, StandardCharsets.UTF_8), local, false);
    }

    private String printed() {
        return printed.toString(StandardCharsets.UTF_8);
    }

    // ------------------------------------------------------------------ conforming use

    void aWholeSessionAgreesWithTheReferenceServer() throws Exception {
        Reference server = plain();
        byte[] big = random(5_000_000, 1), small = "hello\n".getBytes(StandardCharsets.UTF_8);
        Files.write(local.resolve("big.bin"), big);
        Files.write(local.resolve("small.txt"), small);
        Files.write(local.resolve("empty"), new byte[0]);
        Files.writeString(library.resolve("notice.txt"), "read me\n");
        for (int i = 0; i < 700; i++) Files.writeString(files.resolve(String.format("page-%04d.txt", i)), "x");

        try (ClientPool pool = new ClientPool(server::connect, 2)) {
            Cli cli = cli(pool);
            expect(cli.run(List.of("shares")), 0);
            check(printed().contains("read-write  files") && printed().contains("read-only   library"), printed());

            // A listing longer than any one page, complete and in order.
            printed.reset();
            expect(cli.run(List.of("ls", "files")), 0);
            List<String> names = printed().lines().map(line -> line.substring(line.lastIndexOf(' ') + 1)).toList();
            expect(names.size(), 700);
            expect(names, names.stream().sorted().toList());

            for (String name : List.of("big.bin", "small.txt", "empty")) expect(cli.run(List.of("put", "files", name)), 0);
            expect(Files.readAllBytes(files.resolve("big.bin")), big);
            expect(Files.size(files.resolve("empty")), 0L);
            for (String name : List.of("big.bin", "small.txt", "empty")) {
                expect(cli.run(List.of("get", "files", name, "back-" + name)), 0);
                expect(Files.readAllBytes(local.resolve("back-" + name)), Files.readAllBytes(local.resolve(name)));
            }

            // Not replaced without the flag; replaced with it.
            Files.writeString(local.resolve("small.txt"), "changed\n");
            expect(cli.run(List.of("put", "files", "small.txt")), 1);
            expect(Files.readAllBytes(files.resolve("small.txt")), small);
            expect(cli.run(List.of("put", "files", "small.txt", "--overwrite")), 0);
            expect(Files.readString(files.resolve("small.txt")), "changed\n");
            expect(cli.run(List.of("mv", "files", "small.txt", "big.bin")), 1);
            expect(cli.run(List.of("mv", "files", "small.txt", "renamed.txt")), 0);
            check(Files.exists(files.resolve("renamed.txt")) && !Files.exists(files.resolve("small.txt")), "not renamed");
            expect(cli.run(List.of("rm", "files", "renamed.txt")), 0);
            expect(cli.run(List.of("rm", "files", "renamed.txt")), 1);

            // A name typed in decomposed form is the same file as its composed form.
            String decomposed = "café.txt", composed = Normalizer.normalize(decomposed, Normalizer.Form.NFC);
            expect(cli.run(List.of("put", "files", "empty", decomposed)), 0);
            check(Files.exists(files.resolve(composed)), "the name was not stored in NFC");
            expect(cli.run(List.of("rm", "files", composed)), 0);

            // Folders: made one at a time, filled, listed, moved and deleted whole.
            expect(cli.run(List.of("mkdir", "files", "Shows")), 0);
            expect(cli.run(List.of("mkdir", "files", "Shows/Firefly (2002)")), 0);
            expect(cli.run(List.of("mkdir", "files", "Films/2020")), 1);
            expect(cli.run(List.of("put", "files", "big.bin", "Shows/Firefly (2002)/e01.bin")), 0);
            expect(Files.readAllBytes(files.resolve("Shows/Firefly (2002)/e01.bin")), big);
            printed.reset();
            expect(cli.run(List.of("ls", "files", "Shows")), 0);
            check(printed().contains("folder") && printed().contains("Firefly (2002)/"), printed());
            expect(cli.run(List.of("mv", "files", "Shows", "Shows/Firefly (2002)/Shows")), 1);
            expect(cli.run(List.of("mv", "files", "Shows/Firefly (2002)", "Firefly")), 0);
            expect(cli.run(List.of("get", "files", "Firefly/e01.bin", "back-e01.bin")), 0);
            expect(Files.readAllBytes(local.resolve("back-e01.bin")), big);
            expect(cli.run(List.of("rm", "files", "Firefly")), 1);
            expect(cli.run(List.of("rm", "files", "Firefly", "-r")), 0);
            expect(cli.run(List.of("rm", "files", "Shows")), 0);
            check(!Files.exists(files.resolve("Firefly")) && !Files.exists(files.resolve("Shows")), "folders left behind");

            // Refusals: each a request error, the connection usable afterwards.
            printed.reset();
            expect(cli.run(List.of("get", "files", "missing.txt")), 1);
            expect(cli.run(List.of("ls", "nowhere")), 1);
            expect(cli.run(List.of("put", "library", "empty")), 1);
            expect(cli.run(List.of("rm", "library", "notice.txt")), 1);
            expect(cli.run(List.of("put", "files", "empty", "a/b")), 1);
            expect(cli.run(List.of("put", "files", "empty", ".hidden")), 1);
            expect(cli.run(List.of("get", "library", "notice.txt")), 0);
            check(printed().contains("no such file") && printed().contains("may only read") && printed().contains("does not accept that name"), printed());
            expect(pool.open() <= 2, true);
        }
        expectNoViolations();
        // The decomposed name is the one thing here a server may remark on (a SHOULD, 5.1 rule 10).
        for (String note : recorded("NOTE")) check(note.contains("name-not-nfc"), "an unexpected remark from the reference server: " + note);
    }

    void interruptedTransfersResumeAgainstTheReferenceServer() throws Exception {
        Reference server = plain();
        byte[] content = random(3_000_000, 2);
        Files.write(files.resolve("movie.bin"), content);
        Files.write(local.resolve("album.bin"), content);
        AtomicLong readLimit = new AtomicLong(1_000_000), writeLimit = new AtomicLong(Long.MAX_VALUE);
        try (ClientPool pool = new ClientPool(() -> breakable(server, readLimit, writeLimit), 2)) {
            Cli cli = cli(pool);
            expect(cli.run(List.of("get", "files", "movie.bin")), 1);
            check(!Files.exists(local.resolve("movie.bin")), "a partial download has the file's name");
            readLimit.set(Long.MAX_VALUE);
            expect(cli.run(List.of("get", "files", "movie.bin")), 0);
            expect(Files.readAllBytes(local.resolve("movie.bin")), content);
            check(printed().contains("resumed at "), printed());

            printed.reset();
            writeLimit.set(1_200_000);
            expect(cli.run(List.of("put", "files", "album.bin")), 1);
            check(!Files.exists(files.resolve("album.bin")), "a partial upload is visible");
            writeLimit.set(Long.MAX_VALUE);
            // The server may not have noticed yet that the first connection is gone; until it
            // has, the name is still being uploaded to, and BUSY is the right answer.
            int status = 1;
            for (int attempt = 0; attempt < 100 && status != 0; attempt++) {
                status = cli.run(List.of("put", "files", "album.bin"));
                if (status != 0) {
                    check(printed().contains("another upload to that name is in progress"), "the second upload failed: " + printed());
                    Thread.sleep(50);
                }
            }
            expect(status, 0);
            expect(Files.readAllBytes(files.resolve("album.bin")), content);
            check(printed().contains("resumed at "), "the upload started over: " + printed());
        }
        expectNoViolations();
    }

    void severalConnectionsEachKeepToOneRequestAtATime() throws Exception {
        Reference server = plain();
        Path big = local.resolve("big.bin");
        Files.write(big, random(40_000_000, 3));
        Files.writeString(files.resolve("small.txt"), "x");
        String[] lines = {"put files big.bin", "ls files", "shares", "get files small.txt", "ls library", "jobs", "wait", "quit"};
        BufferedReader keyboard = new BufferedReader(new StringReader(String.join("\n", lines) + "\n"));
        try (ClientPool pool = new ClientPool(server::connect, 3)) {
            cli(pool).interact(keyboard);
        }
        check(printed().contains("[1] Uploaded") && printed().contains("small.txt") && printed().contains("[2] Downloaded"), printed());
        expect(Files.readAllBytes(files.resolve("big.bin")), Files.readAllBytes(big));
        expectNoViolations();
    }

    // ------------------------------------------------------------------ a server that misbehaves

    void aMisbehavingServerIsNotBelieved() throws Exception {
        Files.write(files.resolve("report.bin"), random(200_000, 4));
        for (String kind : List.of("wrong-digest", "short-download", "extra-data", "drop-download")) {
            Reference server = plain(kind);
            printed.reset();
            try (ClientPool pool = new ClientPool(server::connect, 1)) {
                Cli cli = cli(pool);
                check(cli.run(List.of("get", "files", "report.bin")) == 1, kind + ": the download was reported as done: " + printed());
                check(!Files.exists(local.resolve("report.bin")), kind + ": a file was kept under the download's name");
                if (kind.equals("wrong-digest")) { // 7.5 rule 5: all of it discarded, nothing kept for resume
                    try (var left = Files.list(local)) {
                        List<String> names = left.map(p -> p.getFileName().toString()).toList();
                        check(names.isEmpty(), "after a digest mismatch the client kept " + names);
                    }
                }
                check(!printed().contains("Exception") && !printed().isBlank(), kind + ": " + printed());
            }
            Files.walk(local).filter(Files::isRegularFile).forEach(p -> p.toFile().delete());
        }
        // The server's own bookkeeping for these modes: the client neither resumed after a
        // wrong digest nor carried on after a broken transfer.
        check(recorded("VIOLATION").isEmpty(), "after a bad download the client went on as if nothing happened: " + recorded("VIOLATION"));

        Reference hostile = plain("hostile-names");
        printed.reset();
        try (ClientPool pool = new ClientPool(hostile::connect, 1)) {
            expect(cli(pool).run(List.of("ls", "files")), 0);
        }
        String listing = printed();
        check(listing.contains("esc.txt") && listing.contains("break.txt"), "the hostile names were not listed: " + listing);
        for (char c : listing.toCharArray()) {
            boolean raw = (c < 0x20 && c != '\n' && c != '\r') || (c >= 0x7f && c <= 0x9f) || (c >= 0x202a && c <= 0x202e) || (c >= 0x2066 && c <= 0x2069);
            if (raw) throw new Failure(String.format("U+%04X from the server reached the terminal raw", (int) c));
        }
        check(listing.lines().noneMatch(line -> line.equals("break.txt")), "a line break in a name made a second entry");
    }

    /** Without this, "no violations" could mean the server judges nothing. */
    void theReferenceServerDoesNoticeAClientThatBreaksTheRules() throws Exception {
        Reference server = plain();
        try (Socket socket = new Socket(InetAddress.getLoopbackAddress(), server.port)) {
            OutputStream out = socket.getOutputStream();
            out.write(new byte[]{0x10, 0, 0, 0, 8, 0x50, 0x52, 0x54, 0x53, 0, 1, 0, 1}); // HELLO
            out.flush();
            socket.getInputStream().readNBytes(19);                                      // HELLO_OK
            out.write(new byte[]{0x34, 0, 0, 0, 1, 0x41});                               // DATA with no upload open
            out.flush();
            socket.setSoTimeout(5_000);
            socket.getInputStream().readAllBytes();
        }
        waitFor(() -> !recorded("VIOLATION").isEmpty(), "the reference server to record a violation");
        check(recorded("VIOLATION").get(0).contains("data-outside-transfer"), recorded("VIOLATION").toString());
    }

    // ------------------------------------------------------------------ inside TLS, with keys

    void theRealProgramWorksAgainstTheReferenceServerOverTls() throws Exception {
        if (!runs("openssl", "version")) throw new Skipped("needs the openssl command to hand the test keys to the Python server");
        Path pems = Files.createDirectory(root.resolve("pem"));
        String pass = "pass:" + new String(TestKeys.PASSPHRASE);
        for (String who : List.of("server", "alice", "mallory")) {
            run("openssl", "pkcs12", "-in", TestKeys.DIRECTORY.resolve(who + ".p12").toString(), "-passin", pass, "-nodes",
                    "-out", pems.resolve(who + ".pem").toString());
        }
        // The TLS layer is given both client certificates; only alice is authorized.
        Path clients = pems.resolve("clients.pem");
        Files.writeString(clients, Files.readString(pems.resolve("alice.pem")) + Files.readString(pems.resolve("mallory.pem")));
        Path authorized = Files.writeString(root.resolve("authorized"), TestKeys.ALICE.fingerprint() + " alice\n");
        List<String> tls = List.of("--tls", "--cert", pems.resolve("server.pem").toString(), "--key", pems.resolve("server.pem").toString(),
                "--authorized", authorized.toString(), "--client-certs", clients.toString());
        Reference server;
        try {
            server = new Reference(tls);
        } catch (Failure noTls) {
            throw new Skipped("this python3 cannot serve TLS 1.3: " + noTls.getMessage().lines().findFirst().orElse(""));
        }
        Path passphrase = Files.writeString(root.resolve("pass"), new String(TestKeys.PASSPHRASE) + "\n");
        TestKeys.makePrivate(passphrase);
        byte[] content = random(2_000_000, 5);
        Files.write(local.resolve("report.bin"), content);

        // First contact: a wrong expectation sends nothing; the right one is remembered.
        expect(program(server, passphrase, "alice", TestKeys.IMPOSTOR.fingerprint(), "shares").status(), 1);
        Ran shares = program(server, passphrase, "alice", TestKeys.SERVER.fingerprint(), "shares");
        check(shares.status() == 0 && shares.out().contains("read-write  files"), shares.out() + server.log);
        expect(program(server, passphrase, "alice", null, "put", "files", "report.bin").status(), 0);
        expect(Files.readAllBytes(files.resolve("report.bin")), content);
        Ran got = program(server, passphrase, "alice", null, "get", "files", "report.bin", "back.bin");
        check(got.status() == 0 && got.out().contains("SHA-256 verified"), got.out());
        expect(Files.readAllBytes(local.resolve("back.bin")), content);
        expectNoViolations();

        // A key the server does not list: the person is told it is the key, and which key.
        Ran refused = program(server, passphrase, "mallory", null, "shares");
        expect(refused.status(), 1);
        check(refused.out().contains("did not accept this key") && refused.out().contains(TestKeys.MALLORY.fingerprint()), refused.out());

        // A server that closes before answering HELLO is the same event to a client (section 3).
        Reference closing = new Reference(concat(tls, List.of("--misbehave", "close-before-hello")));
        Ran closed = program(closing, passphrase, "alice", TestKeys.SERVER.fingerprint(), "shares");
        expect(closed.status(), 1);
        check(closed.out().contains("did not accept this key"), closed.out());
        // One that answers HELLO with an error has accepted the key: the error is what is reported.
        Reference refusing = new Reference(concat(tls, List.of("--misbehave", "refuse-hello")));
        Ran told = program(refusing, passphrase, "alice", TestKeys.SERVER.fingerprint(), "shares");
        expect(told.status(), 1);
        check(told.out().contains("too many connections") && !told.out().contains("did not accept this key"), told.out());
    }

    private record Ran(int status, String out) {
    }

    private Ran program(Reference server, Path passphrase, String key, String expectFingerprint, String... command) {
        List<String> args = new ArrayList<>(List.of("--key=" + TestKeys.DIRECTORY.resolve(key + ".p12"), "--passphrase-file=" + passphrase,
                "--known-servers=" + root.resolve("known-" + server.port)));
        if (expectFingerprint != null) args.add("--expect-fingerprint=" + expectFingerprint);
        args.addAll(List.of("127.0.0.1", String.valueOf(server.port)));
        args.addAll(List.of(command));
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        int status = Cli.start(args.toArray(String[]::new), new BufferedReader(new StringReader("")),
                new PrintStream(bytes, true, StandardCharsets.UTF_8), false, local);
        return new Ran(status, bytes.toString(StandardCharsets.UTF_8));
    }

    // ------------------------------------------------------------------ helpers

    private static <T> List<T> concat(List<T> a, List<T> b) {
        List<T> all = new ArrayList<>(a);
        all.addAll(b);
        return all;
    }

    private Client breakable(Reference server, AtomicLong readLimit, AtomicLong writeLimit) throws IOException {
        Socket socket = new Socket(InetAddress.getLoopbackAddress(), server.port);
        socket.setSoTimeout(15_000);
        InputStream in = new FilterInputStream(socket.getInputStream()) {
            @Override
            public int read(byte[] b, int off, int len) throws IOException {
                if (readLimit.get() <= 0) {
                    socket.close();
                    throw new IOException("the line dropped");
                }
                int n = super.read(b, off, (int) Math.min(len, readLimit.get()));
                if (n > 0 && readLimit.get() != Long.MAX_VALUE) readLimit.addAndGet(-n);
                return n;
            }

            @Override
            public int read() throws IOException {
                byte[] one = new byte[1];
                return read(one, 0, 1) < 0 ? -1 : one[0] & 0xFF;
            }
        };
        OutputStream raw = socket.getOutputStream();
        OutputStream out = new OutputStream() {
            @Override
            public void write(byte[] b, int off, int len) throws IOException {
                if (writeLimit.get() != Long.MAX_VALUE && writeLimit.addAndGet(-len) <= 0) {
                    socket.close();
                    throw new IOException("the line dropped");
                }
                raw.write(b, off, len);
            }

            @Override
            public void write(int b) throws IOException {
                write(new byte[]{(byte) b}, 0, 1);
            }

            @Override
            public void flush() throws IOException {
                raw.flush();
            }
        };
        return new Client(in, out, socket);
    }

    private static boolean runs(String... command) {
        try {
            return new ProcessBuilder(command).redirectErrorStream(true).start().waitFor(10, TimeUnit.SECONDS);
        } catch (IOException | InterruptedException e) {
            return false;
        }
    }

    private static void run(String... command) throws Exception {
        Process process = new ProcessBuilder(command).redirectErrorStream(true).start();
        String said = new String(process.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
        if (!process.waitFor(30, TimeUnit.SECONDS) || process.exitValue() != 0) throw new Failure(command[0] + " failed: " + said);
    }

    private static byte[] random(int size, long seed) {
        byte[] data = new byte[size];
        new Random(seed).nextBytes(data);
        return data;
    }

    private interface Condition {
        boolean holds() throws Exception;
    }

    private static void waitFor(Condition condition, String what) throws Exception {
        long end = System.nanoTime() + 10_000_000_000L;
        while (System.nanoTime() < end) {
            if (condition.holds()) return;
            Thread.sleep(20);
        }
        throw new Failure("timed out waiting for " + what);
    }

    private void setUp() throws IOException {
        root = Files.createTempDirectory("portus-reference-test");
        files = Files.createDirectory(root.resolve("files"));
        library = Files.createDirectory(root.resolve("library"));
        local = Files.createDirectory(root.resolve("local"));
        record = root.resolve("record.txt");
    }

    private void tearDown() throws IOException {
        for (Reference server : started) TestKeys.stopProcessTree(server.process);
        try (var paths = Files.walk(root)) {
            paths.sorted(Comparator.reverseOrder()).forEach(p -> p.toFile().delete());
        }
    }

    public static void main(String[] args) throws Exception {
        if (!Files.exists(SERVER_PY)) {
            System.out.println("  FAIL  " + SERVER_PY + " not found: run from the repository root");
            System.exit(1);
        }
        if (!runs(TestKeys.python(), "--version")) {
            System.out.println("  SKIPPED, ALL OF IT: python3 was not found, so the client was NOT checked against the reference server");
            System.exit(0);
        }
        TestRun.run(ReferenceServerTest.class, args);
    }
}
