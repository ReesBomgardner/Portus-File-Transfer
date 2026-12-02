package portus;

import portus.TestRun.Failure;
import portus.cli.Cli;
import portus.protocol.ClientPool;
import portus.protocol.FrameType;
import portus.protocol.Frames;
import portus.protocol.Messages.*;
import portus.protocol.Client;
import portus.protocol.tls.KnownServers;
import portus.server.FileServer;

import java.io.BufferedReader;
import java.io.ByteArrayOutputStream;
import java.io.FilterInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.PrintStream;
import java.io.StringReader;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Random;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicLong;

import static portus.TestRun.check;
import static portus.TestRun.expect;

/**
 * The command-line client, run as a person or a script runs it, against the
 * real server inside TLS; and against a server made to misbehave, for what a client must not
 * believe. Run: {@code java -cp ... portus.CliTest [name-filter]}.
 */
public final class CliTest {
    private static final FileServer.Limits LIMITS = new FileServer.Limits(
            5_000, 5_000, 30, 5_000, 1, 120_000, 8, 512L * 1024 * 1024, 255, 60 * 60_000L, 5_000, 32, 64, 200, 0);

    private Path root, served, readOnly, local, known, passphrase;
    private FileServer server;
    private final List<String> log = new CopyOnWriteArrayList<>();

    /** What one run of the program printed, and how it ended. */
    private record Ran(int status, String out) {
    }

    private Ran runCli(String key, String keyboard, boolean terminal, String... command) throws IOException {
        List<String> args = new ArrayList<>(List.of("--key=" + TestKeys.DIRECTORY.resolve(key + ".p12"),
                "--passphrase-file=" + passphrase, "--known-servers=" + known));
        if (!terminal) args.add("--expect-fingerprint=" + TestKeys.SERVER.fingerprint());
        args.addAll(List.of("127.0.0.1", String.valueOf(server.port())));
        args.addAll(List.of(command));
        return program(args, keyboard, terminal);
    }

    private Ran program(List<String> args, String keyboard, boolean terminal) {
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        int status = Cli.start(args.toArray(String[]::new), new BufferedReader(new StringReader(keyboard)),
                new PrintStream(bytes, true, StandardCharsets.UTF_8), terminal, local);
        return new Ran(status, bytes.toString(StandardCharsets.UTF_8));
    }

    // ------------------------------------------------------------------ the ordinary uses

    void listsUploadsDownloadsRenamesAndDeletes() throws Exception {
        byte[] content = random(300_000, 1);
        Files.write(local.resolve("report.bin"), content);
        Files.writeString(readOnly.resolve("notice.txt"), "hello\n");

        Ran shares = runCli("alice", "", false, "shares");
        expect(shares.status(), 0);
        check(shares.out().contains("read-write  files") && shares.out().contains("read-only   library"), shares.out());

        expect(runCli("alice", "", false, "put", "files", "report.bin").status(), 0);
        expect(Files.readAllBytes(served.resolve("report.bin")), content);
        Ran listing = runCli("alice", "", false, "ls", "files");
        check(listing.out().contains("300000") && listing.out().contains("report.bin"), listing.out());

        Ran got = runCli("alice", "", false, "get", "files", "report.bin", "copy.bin");
        expect(got.status(), 0);
        check(got.out().contains("SHA-256 verified"), got.out());
        expect(Files.readAllBytes(local.resolve("copy.bin")), content);

        expect(runCli("alice", "", false, "mv", "files", "report.bin", "final report.bin").status(), 0);
        check(Files.exists(served.resolve("final report.bin")) && !Files.exists(served.resolve("report.bin")), "not renamed");
        expect(runCli("alice", "", false, "rm", "files", "final report.bin").status(), 0);
        check(!Files.exists(served.resolve("final report.bin")), "not deleted");

        // From the read-only share: reading works, changing is refused and said so.
        expect(runCli("alice", "", false, "get", "library", "notice.txt").status(), 0);
        expect(Files.readString(local.resolve("notice.txt")), "hello\n");
        Ran refused = runCli("alice", "", false, "rm", "library", "notice.txt");
        expect(refused.status(), 1);
        check(refused.out().contains("may only read"), refused.out());
        check(Files.exists(readOnly.resolve("notice.txt")), "a read-only file was deleted");
    }

    void foldersAreMadeListedMovedAndDeleted() throws Exception {
        byte[] content = random(70_000, 2);
        Files.write(local.resolve("e01.mkv"), content);
        expect(runCli("alice", "", false, "mkdir", "files", "Shows").status(), 0);
        expect(runCli("alice", "", false, "mkdir", "files", "Shows/Firefly (2002)/").status(), 0);
        check(Files.isDirectory(served.resolve("Shows/Firefly (2002)")), "not made");
        Ran deep = runCli("alice", "", false, "mkdir", "files", "Films/2020");
        expect(deep.status(), 1);
        check(deep.out().contains("folder it would go in doesn't exist"), deep.out());

        expect(runCli("alice", "", false, "put", "files", "e01.mkv", "Shows/Firefly (2002)/e01.mkv").status(), 0);
        expect(Files.readAllBytes(served.resolve("Shows/Firefly (2002)/e01.mkv")), content);
        Ran top = runCli("alice", "", false, "ls", "files");
        check(top.out().contains("folder") && top.out().contains("Shows/"), top.out());
        Ran inside = runCli("alice", "", false, "ls", "files", "Shows/Firefly (2002)");
        check(inside.out().contains("70000") && inside.out().contains("e01.mkv"), inside.out());

        // A download takes the file's own name, not its path.
        Files.createDirectories(local.resolve("got"));
        expect(runCli("alice", "", false, "get", "files", "Shows/Firefly (2002)/e01.mkv", "got").status(), 0);
        expect(Files.readAllBytes(local.resolve("got/e01.mkv")), content);

        Ran moved = runCli("alice", "", false, "mv", "files", "Shows/Firefly (2002)/e01.mkv", "e01.mkv");
        expect(moved.status(), 0);
        check(moved.out().startsWith("Moved"), moved.out());
        check(Files.exists(served.resolve("e01.mkv")), "not moved");
        Ran intoItself = runCli("alice", "", false, "mv", "files", "Shows", "Shows/Firefly (2002)/Shows");
        expect(intoItself.status(), 1);
        check(intoItself.out().contains("into itself"), intoItself.out());

        expect(runCli("alice", "", false, "mv", "files", "e01.mkv", "Shows/e01.mkv").status(), 0);
        Ran notEmpty = runCli("alice", "", false, "rm", "files", "Shows");
        expect(notEmpty.status(), 1);
        check(notEmpty.out().contains("-r"), notEmpty.out());
        check(Files.exists(served.resolve("Shows/e01.mkv")), "a refused delete removed something");
        Ran gone = runCli("alice", "", false, "rm", "files", "Shows", "-r");
        expect(gone.status(), 0);
        check(!Files.exists(served.resolve("Shows")), "not deleted");
    }

    void refusalsAreExplainedAndMistakesGetUsage() throws Exception {
        Ran missing = runCli("alice", "", false, "get", "files", "nothing.txt");
        expect(missing.status(), 1);
        check(missing.out().contains("no such file"), missing.out());
        check(!Files.exists(local.resolve("nothing.txt")), "a refused download left a file");
        try (var left = Files.list(local)) {
            expect(left.count(), 0L);
        }

        Ran noShare = runCli("alice", "", false, "ls", "payroll");
        expect(noShare.status(), 1);
        check(noShare.out().contains("no such share, or this key may not use it"), noShare.out());

        // "share/folder" is the natural thing to type: said locally, nothing sent.
        Ran slash = runCli("alice", "", false, "ls", "files/Shows");
        expect(slash.status(), 2);
        check(slash.out().contains("the path goes after the share, as in: ls files Shows"), slash.out());

        Files.writeString(served.resolve("taken.txt"), "theirs");
        Files.writeString(local.resolve("taken.txt"), "mine");
        Ran exists = runCli("alice", "", false, "put", "files", "taken.txt");
        expect(exists.status(), 1);
        check(exists.out().contains("--overwrite"), exists.out());
        expect(Files.readString(served.resolve("taken.txt")), "theirs");
        expect(runCli("alice", "", false, "put", "files", "taken.txt", "--overwrite").status(), 0);
        expect(Files.readString(served.resolve("taken.txt")), "mine");

        for (String[] mistyped : new String[][]{{"ls"}, {"get", "files"}, {"frobnicate"}, {"rm", "files", "a", "b"}, {"ls", "files", "--force"}}) {
            Ran usage = runCli("alice", "", false, mistyped);
            expect(usage.status(), 2);
            check(usage.out().contains("Usage:") || usage.out().contains("Commands:") || usage.out().contains("unknown option"), usage.out());
        }
        expect(program(List.of("127.0.0.1", "1"), "", false).status(), 2); // no key
        expect(runCli("alice", "", false, "get", "files", "taken.txt", "bad\u0000path").status(), 1); // said, not thrown
        expect(Cli.words("put files \"my file.txt\" a\\ b  \"\""), List.of("put", "files", "my file.txt", "a b", ""));
    }

    void nothingLocalIsReplacedUnlessAsked() throws Exception {
        Files.writeString(served.resolve("a.txt"), "from the server");
        Files.writeString(local.resolve("a.txt"), "my own work");
        Ran refused = runCli("alice", "", false, "get", "files", "a.txt");
        expect(refused.status(), 1);
        check(refused.out().contains("--overwrite"), refused.out());
        expect(Files.readString(local.resolve("a.txt")), "my own work");
        check(log.stream().noneMatch(l -> l.contains("DOWNLOAD")), "the download was requested anyway: " + log);
        expect(runCli("alice", "", false, "get", "files", "a.txt", "--overwrite").status(), 0);
        expect(Files.readString(local.resolve("a.txt")), "from the server");
    }

    // ------------------------------------------------------------------ keys

    void theFirstConnectionAsksAndRemembersOnlyAYes() throws Exception {
        // A person at a terminal: shown the fingerprint, and "no" sends nothing.
        Ran no = runCli("alice", "no\n", true, "shares");
        expect(no.status(), 1);
        check(no.out().contains(TestKeys.SERVER.fingerprint()) && no.out().contains("was not accepted"), no.out());
        check(log.stream().noneMatch(l -> l.contains("connected: user")), "something was sent before the key was accepted: " + log);
        check(!Files.exists(known) || Files.readString(known).isBlank(), "a refused key was remembered");

        Ran yes = runCli("alice", "maybe\nyes\n", true, "shares");
        expect(yes.status(), 0);
        check(yes.out().contains("first connection") && yes.out().contains("read-write  files"), yes.out());
        Ran again = runCli("alice", "", true, "shares"); // remembered: no question, nothing to answer it with
        expect(again.status(), 0);
        check(!again.out().contains("first connection"), again.out());
    }

    void aScriptNeverAcceptsAKeyNobodyLookedAt() throws Exception {
        List<String> args = List.of("--key=" + TestKeys.DIRECTORY.resolve("alice.p12"), "--passphrase-file=" + passphrase,
                "--known-servers=" + known, "127.0.0.1", String.valueOf(server.port()), "shares");
        Ran unattended = program(args, "yes\n", false); // no terminal, no --expect-fingerprint
        expect(unattended.status(), 1);
        check(unattended.out().contains("was not accepted"), unattended.out());
        check(log.stream().noneMatch(l -> l.contains("connected: user")), "connected anyway: " + log);

        List<String> wrong = new ArrayList<>(args);
        wrong.add(2, "--expect-fingerprint=" + TestKeys.IMPOSTOR.fingerprint());
        expect(program(wrong, "", false).status(), 1);
    }

    /**
     * A pairing code stands for host and port and trusts the key it names from the first
     * connection, asking nothing; one naming another key is refused and trusts nothing.
     */
    void aPairingCodeTrustsItsKeyAndNoOther() throws Exception {
        String code = new portus.protocol.tls.Pairing("127.0.0.1", server.port(), TestKeys.SERVER.fingerprint()).toString();
        String key = "--key=" + TestKeys.DIRECTORY.resolve("alice.p12");
        Ran wrong = program(List.of(key, "--passphrase-file=" + passphrase, "--known-servers=" + known,
                new portus.protocol.tls.Pairing("127.0.0.1", server.port(), TestKeys.IMPOSTOR.fingerprint()).toString(), "shares"), "", false);
        expect(wrong.status(), 1);
        check(!Files.exists(known) || !Files.readString(known).contains(":" + server.port()), "a refused key was trusted");

        Ran paired = program(List.of(key, "--passphrase-file=" + passphrase, "--known-servers=" + known, code, "shares"), "", false);
        expect(paired.status(), 0);
        check(paired.out().contains("files"), paired.out());
        expect(new KnownServers(known).fingerprintOf("127.0.0.1", server.port()), TestKeys.SERVER.fingerprint());

        Ran mistyped = program(List.of(key, "--passphrase-file=" + passphrase, "portus://127.0.0.1#SHA256:x", "shares"), "", false);
        expect(mistyped.status(), 2);

        for (String bad : List.of("portus://host#" + TestKeys.SERVER.fingerprint(), "portus://host:99999#" + TestKeys.SERVER.fingerprint(),
                "portus://host:3443", "portus://host:3443#SHA256:short", "portus://[::1#" + TestKeys.SERVER.fingerprint())) {
            try {
                portus.protocol.tls.Pairing.parse(bad);
                throw new TestRun.Failure("accepted " + bad);
            } catch (IllegalArgumentException expected) {
                // refused, with a reason
            }
        }
        var v6 = portus.protocol.tls.Pairing.parse("portus://[fe80::1]:3443#" + TestKeys.SERVER.fingerprint());
        expect(v6.host(), "fe80::1");
        expect(portus.protocol.tls.Pairing.parse(v6.toString()), v6);
    }

    /** --forget removes one server's trusted key, and only on purpose: a different key is never pinned over it. */
    void aServerIsForgottenOnlyWhenAsked() throws Exception {
        KnownServers servers = new KnownServers(known);
        servers.remember("other.example", 3443, TestKeys.BOB.fingerprint());
        servers.remember("127.0.0.1", server.port(), TestKeys.SERVER.fingerprint());
        check(!servers.pin("127.0.0.1", server.port(), TestKeys.IMPOSTOR.fingerprint()), "a pairing code replaced a trusted key");
        expect(servers.fingerprintOf("127.0.0.1", server.port()), TestKeys.SERVER.fingerprint());

        Ran forgot = program(List.of("--known-servers=" + known, "--forget", "127.0.0.1", String.valueOf(server.port())), "", false);
        expect(forgot.status(), 0);
        check(forgot.out().contains(TestKeys.SERVER.fingerprint()), forgot.out());
        expect(servers.fingerprintOf("127.0.0.1", server.port()), null);
        expect(servers.fingerprintOf("other.example", 3443), TestKeys.BOB.fingerprint());

        Ran again = program(List.of("--known-servers=" + known, "--forget", "127.0.0.1", String.valueOf(server.port())), "", false);
        expect(again.status(), 0);
        check(again.out().contains("No key is trusted"), again.out());
        expect(program(List.of("--known-servers=" + known, "--forget", "127.0.0.1"), "", false).status(), 2);
    }

    void aChangedServerKeyStopsEverything() throws Exception {
        expect(runCli("alice", "", false, "shares").status(), 0);
        // The same address now answers with another key.
        int port = server.port();
        server.close();
        Path keys = TestKeys.authorizeAliceAndBob(root.resolve("authorized_keys"));
        FileServer impostor = TestKeys.serveToAll(List.of(new FileServer.Share("files", served, true, 0)),
                new InetSocketAddress(InetAddress.getLoopbackAddress(), port), LIMITS, log::add, TestKeys.IMPOSTOR, keys, System::currentTimeMillis);
        for (int attempt = 0; ; attempt++) { // the port the real server just left can take a moment to come free
            try {
                impostor.start();
                break;
            } catch (java.net.BindException busy) {
                if (attempt == 100) throw busy;
                Thread.sleep(50);
            }
        }
        try {
            log.clear();
            Files.writeString(local.resolve("secret.txt"), "not for them");
            Ran changed = runCli("alice", "yes\n", true, "put", "files", "secret.txt");
            expect(changed.status(), 1);
            check(changed.out().contains("HAS CHANGED") && changed.out().contains(TestKeys.SERVER.fingerprint())
                    && changed.out().contains(TestKeys.IMPOSTOR.fingerprint()), changed.out());
            check(!changed.out().contains("Accept this key"), "a changed key was offered for acceptance: " + changed.out());
            check(!Files.exists(served.resolve("secret.txt")), "the file was sent to the changed server");
            check(log.stream().noneMatch(l -> l.contains("connected: user")), "the client went on: " + log);
        } finally {
            impostor.close();
        }
    }

    void aKeyTheServerDoesNotKnowIsToldSo() throws Exception {
        Ran refused = runCli("mallory", "", false, "shares");
        expect(refused.status(), 1);
        check(refused.out().contains("did not accept this key") && refused.out().contains("authorized keys")
                && refused.out().contains(TestKeys.MALLORY.fingerprint()), refused.out());
        check(!refused.out().contains("Exception") && !refused.out().contains("\tat "), "a stack trace or exception name was printed: " + refused.out());
    }

    // ------------------------------------------------------------------ the pool

    void browsingWorksDuringATransfer() throws Exception {
        Path big = local.resolve("big.bin");
        try (var file = new java.io.RandomAccessFile(big.toFile(), "rw")) {
            file.setLength(400L * 1024 * 1024);
        }
        Files.writeString(served.resolve("small.txt"), "x");
        Ran session = interactive(4, "put files big.bin", "ls files", "shares", "jobs", "wait", "quit");
        check(session.out().contains("[1] started: put files/big.bin"), session.out());
        check(session.out().contains("small.txt"), "the listing did not work: " + session.out());
        check(session.out().contains("[1] Uploaded"), "the upload did not finish: " + session.out());
        int begun = indexOf("BEGIN UPLOAD \"big.bin\""), stored = indexOf("UPLOAD \"big.bin\" to \"files\": stored");
        int listed = indexOf("LIST \"files\"");
        check(begun >= 0 && stored > begun, "the upload is not in the server log: " + log);
        check(listed > begun && listed < stored, "the listing was not served while the upload was running: begun " + begun
                + ", listed " + listed + ", stored " + stored);
        // The part of the answer that is the pool: with one connection the same session has to wait.
        Files.delete(served.resolve("big.bin"));
        log.clear();
        interactive(1, "put files big.bin", "ls files", "quit");
        check(indexOf("LIST \"files\"") > indexOf("UPLOAD \"big.bin\" to \"files\": stored"), "with one connection the listing did not wait: " + log);
    }

    /** An interactive session whose second line is typed only once the server has begun the first line's transfer. */
    private Ran interactive(int connections, String... lines) throws Exception {
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        PrintStream out = new PrintStream(bytes, true, StandardCharsets.UTF_8);
        BufferedReader keyboard = new BufferedReader(new StringReader("")) {
            private int next;

            @Override
            public String readLine() {
                if (next == 1) {
                    try {
                        waitFor(() -> log.stream().anyMatch(l -> l.contains("BEGIN ")), "the transfer to begin");
                    } catch (Exception e) {
                        throw new Failure(e.toString());
                    }
                }
                return next < lines.length ? lines[next++] : null;
            }
        };
        try (ClientPool pool = new ClientPool(() -> TestKeys.connect(server.port(), TestKeys.ALICE), connections)) {
            new Cli(pool, out, local, false).interact(keyboard);
        }
        return new Ran(0, bytes.toString(StandardCharsets.UTF_8));
    }

    private int indexOf(String part) {
        for (int i = 0; i < log.size(); i++) {
            if (log.get(i).contains(part)) return i;
        }
        return -1;
    }

    void aConnectionLeftOutOfStepIsNotUsedAgain() throws Exception {
        Files.write(served.resolve("a.bin"), random(200_000, 2));
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        try (ClientPool pool = new ClientPool(() -> TestKeys.connect(server.port(), TestKeys.ALICE), 1)) {
            Cli cli = new Cli(pool, new PrintStream(bytes, true, StandardCharsets.UTF_8), local, false);
            // The server has approved and is sending; this side cannot write where it was told to.
            expect(cli.run(List.of("get", "files", "a.bin", "no-such-folder/a.bin")), 1);
            // The unread file data must not be taken for the answer to the next request.
            expect(cli.run(List.of("ls", "files")), 0);
            expect(cli.run(List.of("get", "files", "a.bin")), 0);
        }
        check(bytes.toString(StandardCharsets.UTF_8).contains("a.bin"), bytes.toString(StandardCharsets.UTF_8));
        expect(Files.readAllBytes(local.resolve("a.bin")), Files.readAllBytes(served.resolve("a.bin")));
    }

    // ------------------------------------------------------------------ resume

    void aBrokenDownloadAndUploadContinueWhereTheyStopped() throws Exception {
        byte[] content = random(3_000_000, 3);
        Files.write(served.resolve("movie.bin"), content);
        Files.write(local.resolve("album.bin"), content);
        AtomicLong readLimit = new AtomicLong(1_000_000), writeLimit = new AtomicLong(Long.MAX_VALUE);
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        try (ClientPool pool = new ClientPool(() -> breakable(readLimit, writeLimit), 2)) {
            Cli cli = new Cli(pool, new PrintStream(bytes, true, StandardCharsets.UTF_8), local, false);

            expect(cli.run(List.of("get", "files", "movie.bin")), 1); // the line drops a third of the way in
            check(!Files.exists(local.resolve("movie.bin")), "a partial download has the file's name");
            readLimit.set(Long.MAX_VALUE);
            expect(cli.run(List.of("get", "files", "movie.bin")), 0);
            expect(Files.readAllBytes(local.resolve("movie.bin")), content);
            String said = bytes.toString(StandardCharsets.UTF_8);
            check(said.contains("resumed at ") && said.contains("SHA-256 verified"), said);
            check(log.stream().anyMatch(l -> l.matches(".*DOWNLOAD \"movie.bin\".*: sent \\d+ of 3000000 bytes") && !l.contains("sent 3000000 of")),
                    "the second download did not ask for the rest only: " + log);

            bytes.reset();
            writeLimit.set(1_200_000);
            expect(cli.run(List.of("put", "files", "album.bin")), 1);
            check(!Files.exists(served.resolve("album.bin")), "a partial upload is visible");
            writeLimit.set(Long.MAX_VALUE);
            // The server may not have noticed yet that the first connection is gone; until it
            // has, the name is still being uploaded to, and BUSY is the right answer.
            int status = 1;
            for (int attempt = 0; attempt < 100 && status != 0; attempt++) {
                status = cli.run(List.of("put", "files", "album.bin"));
                if (status != 0) {
                    check(bytes.toString(StandardCharsets.UTF_8).contains("another upload to that name is in progress"), "the second upload failed: " + bytes.toString(StandardCharsets.UTF_8));
                    Thread.sleep(50);
                }
            }
            expect(status, 0);
            expect(Files.readAllBytes(served.resolve("album.bin")), content);
            check(bytes.toString(StandardCharsets.UTF_8).contains("resumed at "), bytes.toString(StandardCharsets.UTF_8));

            // And asked not to: from the start.
            bytes.reset();
            Files.delete(local.resolve("movie.bin"));
            readLimit.set(1_000_000);
            expect(cli.run(List.of("get", "files", "movie.bin")), 1);
            readLimit.set(Long.MAX_VALUE);
            expect(cli.run(List.of("get", "files", "movie.bin", "--no-resume")), 0);
            check(!bytes.toString(StandardCharsets.UTF_8).contains("resumed at "), bytes.toString(StandardCharsets.UTF_8));
            expect(Files.readAllBytes(local.resolve("movie.bin")), content);
        }
    }

    /** A real TLS connection whose line can be made to drop after so many bytes in either direction. */
    private Client breakable(AtomicLong readLimit, AtomicLong writeLimit) throws IOException {
        Socket socket = TestKeys.handshake(server.port(), TestKeys.ALICE);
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

    // ------------------------------------------------------------------ a server that lies

    /** Names a conforming server never sends: what a hostile or broken one could. */
    private static final List<String> HOSTILE = List.of("\u001b[2J\u001b[31mwiped.txt", "one\ntwo.txt", "\u009b31mcsi.txt",
            "gpj.‮txt", "../outside.txt", "tab\there.txt", "bell\u0007.txt", "⁦isolate⁩.txt", "nul\u0000.txt");

    /**
     * An error code this client does not know is reported
     * as the server's answer, with its number, not mistaken for one it does know or for a local
     * failure.
     */
    void anErrorCodeThisClientDoesNotKnowIsReportedAsSuch() {
        String said = Cli.explain(new portus.protocol.RequestFailedException(0x0F0F, false));
        check(said.startsWith("Refused: ") && said.contains("doesn't know") && said.contains("0x0F0F"), said);
        String fatal = Cli.explain(new portus.protocol.RequestFailedException(0x0F0F, true));
        check(fatal.contains("closed the connection"), fatal);
    }

    void whatAServerSendsNeverReachesTheTerminalRaw() throws Exception {
        try (ServerSocket listener = new ServerSocket(0, 10, InetAddress.getLoopbackAddress())) {
            Thread.ofVirtual().start(() -> lyingServer(listener, false));
            ByteArrayOutputStream bytes = new ByteArrayOutputStream();
            try (ClientPool pool = new ClientPool(() -> plain(listener.getLocalPort()), 2)) {
                Cli cli = new Cli(pool, new PrintStream(bytes, true, StandardCharsets.UTF_8), local, true);
                cli.run(List.of("shares"));
                cli.run(List.of("ls", "files"));
                for (String name : HOSTILE) {
                    cli.run(List.of("get", "files", name));     // refused here, or fetched and reported: either way, printed
                    cli.run(List.of("rm", "files", name));
                    cli.run(List.of("mv", "files", name, name + "2"));
                }
                cli.run(List.of(HOSTILE.get(0)));
            }
            String printed = bytes.toString(StandardCharsets.UTF_8);
            check(printed.contains("wiped.txt") && printed.contains("outside.txt"), "the names were not shown at all: " + printed);
            for (int i = 0; i < printed.length(); i++) {
                char c = printed.charAt(i);
                boolean control = (c < 0x20 && c != '\n' && c != '\r') || (c >= 0x7f && c <= 0x9f);
                boolean bidi = (c >= 0x202a && c <= 0x202e) || (c >= 0x2066 && c <= 0x2069) || c == 0x200e || c == 0x200f;
                boolean lineBreak = c == 0x2028 || c == 0x2029;
                if (control || bidi || lineBreak) {
                    throw new Failure(String.format("U+%04X reached the terminal raw, at %d in: %s", (int) c, i,
                            printed.substring(Math.max(0, i - 40), i).replaceAll("\\p{Cntrl}", "?")));
                }
            }
            // One name per line: a line break inside a name must not make a second entry.
            check(printed.lines().noneMatch(line -> line.equals("two.txt")), "a name was split over two lines");
            // And no name was turned into a path out of the working folder.
            check(!Files.exists(root.resolve("outside.txt")), "a name with ../ was written outside the working folder");
            try (var files = Files.list(root)) {
                expect(files.map(p -> p.getFileName().toString()).sorted().toList(),
                        List.of("authorized_keys", "known_servers", "library", "local", "pass", "served").stream()
                                .filter(n -> Files.exists(root.resolve(n))).toList());
            }
        }
    }

    void aDownloadIsKeptOnlyIfItsDigestMatches() throws Exception {
        try (ServerSocket listener = new ServerSocket(0, 10, InetAddress.getLoopbackAddress())) {
            Thread.ofVirtual().start(() -> lyingServer(listener, true));
            ByteArrayOutputStream bytes = new ByteArrayOutputStream();
            try (ClientPool pool = new ClientPool(() -> plain(listener.getLocalPort()), 2)) {
                Cli cli = new Cli(pool, new PrintStream(bytes, true, StandardCharsets.UTF_8), local, false);
                expect(cli.run(List.of("get", "files", "report.txt")), 1);
            }
            check(bytes.toString(StandardCharsets.UTF_8).contains("SHA-256") && bytes.toString(StandardCharsets.UTF_8).contains("nothing was kept"),
                    bytes.toString(StandardCharsets.UTF_8));
            try (var left = Files.list(local)) {
                expect(left.map(p -> p.getFileName().toString()).toList(), List.of());
            }
        }
    }

    private static Client plain(int port) throws IOException {
        Socket socket = new Socket(InetAddress.getLoopbackAddress(), port);
        socket.setSoTimeout(8_000);
        return new Client(socket.getInputStream(), socket.getOutputStream(), socket);
    }

    /** Speaks just enough of the protocol to say things a real server never would. */
    private static void lyingServer(ServerSocket listener, boolean wrongDigest) {
        while (true) {
            Socket socket;
            try {
                socket = listener.accept();
            } catch (IOException closed) {
                return;
            }
            Thread.ofVirtual().start(() -> {
                try (socket) {
                    InputStream in = socket.getInputStream();
                    OutputStream out = socket.getOutputStream();
                    while (true) {
                        Frames.Header header = Frames.readHeader(in);
                        if (header == null) return;
                        Frames.readPayload(in, header);
                        byte[] content = "the content\n".getBytes(StandardCharsets.UTF_8);
                        switch (header.type()) {
                            case HELLO -> Frames.write(out, FrameType.HELLO_OK, new HelloOk(1, 255, 300, 1L << 30).encode());
                            case LIST_SHARES -> Frames.write(out, FrameType.SHARES, new Shares(List.of(new ShareEntry("files", 2, 0, 0),
                                    new ShareEntry("\u001b]0;owned\u0007share", 1, 0, 0))).encode());
                            case LIST -> {
                                List<FileEntry> files = new ArrayList<>();
                                for (String name : HOSTILE) files.add(new FileEntry(name, 12, 0));
                                Frames.write(out, FrameType.LIST_PAGE, new ListPage(false, files).encode());
                            }
                            case DOWNLOAD -> {
                                Frames.write(out, FrameType.DOWNLOAD_OK, new DownloadOk(content.length, 0).encode());
                                Frames.write(out, FrameType.DATA, content);
                                byte[] digest = MessageDigest.getInstance("SHA-256").digest(content);
                                if (wrongDigest) digest[0] ^= 1;
                                Frames.write(out, FrameType.END, new End(digest).encode());
                            }
                            default -> Frames.write(out, FrameType.OK, new byte[0]);
                        }
                    }
                } catch (Exception ignored) {
                }
            });
        }
    }

    // ------------------------------------------------------------------ helpers

    private static byte[] random(int size, long seed) {
        byte[] data = new byte[size];
        new Random(seed).nextBytes(data);
        return data;
    }

    private interface Condition {
        boolean holds() throws Exception;
    }

    private static void waitFor(Condition condition, String what) throws Exception {
        long end = System.nanoTime() + 15_000_000_000L;
        while (System.nanoTime() < end) {
            if (condition.holds()) return;
            Thread.sleep(5);
        }
        throw new Failure("timed out waiting for " + what);
    }

    private void setUp() throws IOException {
        root = Files.createTempDirectory("portus-cli-test");
        served = Files.createDirectory(root.resolve("served"));
        readOnly = Files.createDirectory(root.resolve("library"));
        local = Files.createDirectory(root.resolve("local"));
        known = root.resolve("known_servers");
        passphrase = Files.writeString(root.resolve("pass"), new String(TestKeys.PASSPHRASE) + "\n");
        TestKeys.makePrivate(passphrase);
        Path keys = TestKeys.authorizeAliceAndBob(root.resolve("authorized_keys"));
        server = TestKeys.serveToAll(List.of(new FileServer.Share("files", served, true, 0), new FileServer.Share("library", readOnly, false, 0)),
                new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), LIMITS, log::add, TestKeys.SERVER, keys, System::currentTimeMillis);
        server.start();
    }

    private void tearDown() throws IOException {
        server.close();
        try (var paths = Files.walk(root)) {
            paths.sorted(Comparator.reverseOrder()).forEach(p -> p.toFile().delete());
        }
    }

    public static void main(String[] args) throws Exception {
        TestRun.run(CliTest.class, args);
    }
}
