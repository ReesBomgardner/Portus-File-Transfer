package portus;

import portus.TestRun.Failure;
import portus.TestRun.Skipped;
import portus.protocol.tls.KnownServers;
import portus.protocol.tls.TlsClient;
import portus.protocol.Client;
import portus.server.AuditLog;
import portus.server.Policy;
import portus.server.ServerConfig;
import portus.server.FileServer;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Random;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

import static portus.TestRun.check;
import static portus.TestRun.expect;

/**
 * The server as a daemon: one configuration file, a stop on purpose that leaves the audit log
 * anchored, a check of the configuration before a restart, and a health check that only the
 * right server passes. Most tests run the real program in a child JVM, as Docker or a service
 * manager would.
 */
public final class DaemonTest {
    private static int passed, failed, skipped;
    private Path root;
    private int configs;

    public static void main(String[] args) throws Exception {
        DaemonTest t = new DaemonTest();
        t.run("theConfigurationIsReadWholeOrRefusedWithItsLine", t::theConfigurationIsReadWholeOrRefusedWithItsLine);
        t.run("aStopClosesIdleConnectionsAndGivesRequestsTheirGrace", t::aStopClosesIdleConnectionsAndGivesRequestsTheirGrace);
        t.run("aStoppedServerLeavesItsRecordEndedAndAnchored", t::aStoppedServerLeavesItsRecordEndedAndAnchored);
        t.run("anEditedServerSettingIsReportedAsNeedingARestart", t::anEditedServerSettingIsReportedAsNeedingARestart);
        t.run("checkConfigPassesAGoodFileAndNamesEachProblem", t::checkConfigPassesAGoodFileAndNamesEachProblem);
        t.run("healthIsTrueOnlyWhenThisServerAnswers", t::healthIsTrueOnlyWhenThisServerAnswers);
        t.run("aShareOnAFilesystemThatRewritesNamesIsRefused", t::aShareOnAFilesystemThatRewritesNamesIsRefused);
        System.out.printf("%n%d passed, %d failed, %d skipped%n", passed, failed, skipped);
        System.exit(failed == 0 ? 0 : 1);
    }

    // ------------------------------------------------------------------ the configuration file

    void theConfigurationIsReadWholeOrRefusedWithItsLine() throws Exception {
        Path files = Files.createDirectory(root.resolve("files"));
        Path good = write("portus.conf",
                "# a whole server in one file",
                "listen 0.0.0.0:4443",
                "key keys/server.p12",
                "passphrase-file /run/secrets/passphrase",
                "authorized-keys authorized_keys",
                "audit-log state/audit.log",
                "audit-anchor state/anchors",
                "anchor-every 50",
                "limit max-file-size 2G",
                "limit keep-free 5G",
                "limit max-connections 20",
                "limit idle-timeout 600",
                "limit partial-retention 48",
                "limit stop-grace 9",
                "share files " + files,
                "grant * files ro");
        ServerConfig c = ServerConfig.parse(good);
        expect(c.listen(), new InetSocketAddress(InetAddress.getByName("0.0.0.0"), 4443));
        expect(c.reachableLocally().getAddress().isLoopbackAddress(), true);
        expect(c.key(), root.resolve("keys/server.p12"));               // relative to the file's folder
        expect(c.passphraseFile(), root.resolve("/run/secrets/passphrase")); // absolute; on Windows rooted on this drive
        expect(c.auditAnchor(), root.resolve("state/anchors"));
        expect(c.anchorEvery(), 50);
        expect(c.limits().maxFileSize(), 2L << 30);
        expect(c.limits().keepFreeBytes(), 5L << 30);
        expect(c.limits().maxConnections(), 20);
        expect(c.limits().idleSeconds(), 600);
        expect(c.limits().partialRetentionMs(), 48 * 3_600_000L);
        expect(c.stopGraceSeconds(), 9L);
        expect(Policy.parse(good).all().size(), 1);                     // the same file, read for its shares

        ServerConfig defaults = ServerConfig.parse(write("min.conf", "key k.p12", "authorized-keys a", "audit-log l"));
        expect(defaults.listen(), new InetSocketAddress(InetAddress.getLoopbackAddress(), ServerConfig.DEFAULT_PORT));
        expect(defaults.limits(), FileServer.Limits.defaults());
        expect(defaults.limits().maxFileSize(), FileServer.Limits.NO_FILE_SIZE_LIMIT); // no size limit unless set
        expect(defaults.limits().keepFreeBytes(), 1L << 30);

        String base = "key k.p12\nauthorized-keys a\naudit-log l\n";
        refused(base + "listen localhost:3443", "line 4", "not an IP address");  // no DNS at start
        refused(base + "listen 999.1.1.1:3443", "line 4", "not an IP address");
        refused(base + "listen 127.0.0.1", "line 4", "ADDRESS:PORT");
        refused(base + "listen 127.0.0.1:70000", "line 4", "outside");
        refused(base + "key other.p12", "line 4", "given twice");
        refused(base + "limit max-connections 0", "line 4", "outside");
        refused(base + "limit max-conections 5", "line 4", "unknown limit");
        refused(base + "limit max-file-size lots", "line 4", "not a size");
        refused(base + "limit keep-free plenty", "line 4", "not a size");
        refused(base + "anchor-every 10", null, "need an audit-anchor");
        refused("authorized-keys a\naudit-log l\n", null, "missing key");
        try {
            ServerConfig.parse(root.resolve("no-such.conf"));
            throw new Failure("a missing file was accepted");
        } catch (IOException e) {
            check(e.getMessage().startsWith("there is no configuration file at "), e.getMessage());
        }
        // A statement neither part knows is refused by the share and grant parser, with its line.
        try {
            Policy.parse(write("typo.conf", base + "lisen 127.0.0.1:1"));
            throw new Failure("a misspelt statement was accepted");
        } catch (IOException e) {
            check(e.getMessage().contains("line 4") && e.getMessage().contains("unknown statement"), e.getMessage());
        }
    }

    private void refused(String text, String line, String why) throws IOException {
        Path file = write("bad.conf", text);
        try {
            ServerConfig.parse(file);
            throw new Failure("accepted: " + text.replace('\n', '|'));
        } catch (IOException e) {
            check(e.getMessage().contains(why) && (line == null || e.getMessage().contains(line)),
                    "for " + text.replace('\n', '|') + ": " + e.getMessage());
        }
    }

    // ------------------------------------------------------------------ stopping

    /**
     * In-process, where the moment can be controlled: a connection waiting for its next request
     * is closed at once; one in the middle of an upload gets the grace, and is counted when the
     * grace runs out.
     */
    /**
     * A share on a filesystem that rewrites names is refused at start, by name, and by
     * the configuration check; one that keeps them is not. The refusing case needs macOS, which
     * can still make an HFS+ volume (in a disk image, here).
     */
    void aShareOnAFilesystemThatRewritesNamesIsRefused() throws Exception {
        check(FileServer.namesRewritten(root) == null, "this test's own folder was taken for one that rewrites names");
        boolean mac = System.getProperty("os.name", "").startsWith("Mac");
        if (!mac || !Files.isExecutable(Path.of("/usr/bin/hdiutil"))) throw new Skipped("an HFS+ volume can only be made here on macOS");
        Path image = root.resolve("hfs.dmg"), mount = Files.createDirectory(root.resolve("hfs"));
        run("/usr/bin/hdiutil", "create", "-quiet", "-size", "8m", "-fs", "HFS+", "-volname", "PortusTest", image.toString());
        run("/usr/bin/hdiutil", "attach", "-quiet", "-nobrowse", "-mountpoint", mount.toString(), image.toString());
        try {
            String why = FileServer.namesRewritten(mount);
            check(why != null && why.contains("HFS+"), "an HFS+ volume was taken for one that keeps names: " + why);
            FileServer server = TestKeys.serveToAll(List.of(new FileServer.Share("files", mount, true, 0)),
                    new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), FileServer.Limits.defaults(), line -> { },
                    TestKeys.SERVER, TestKeys.authorizeAliceAndBob(root.resolve("authorized_keys")), System::currentTimeMillis);
            try {
                server.start();
                server.stop(1_000);
                throw new Failure("the server started on an HFS+ share");
            } catch (IOException refused) {
                check(refused.getMessage().contains("\"files\"") && refused.getMessage().contains("HFS+"), refused.getMessage());
            }
            try (var files = Files.list(mount)) {
                check(files.noneMatch(f -> f.getFileName().toString().startsWith(".portus-name-probe")), "the probe was left behind");
            }
        } finally {
            run("/usr/bin/hdiutil", "detach", "-quiet", "-force", mount.toString());
        }
    }

    private static void run(String... command) throws Exception {
        Process p = new ProcessBuilder(command).redirectErrorStream(true).start();
        String out = new String(p.getInputStream().readAllBytes());
        if (!p.waitFor(60, java.util.concurrent.TimeUnit.SECONDS) || p.exitValue() != 0) {
            throw new Failure(String.join(" ", command) + " failed: " + out);
        }
    }

    void aStopClosesIdleConnectionsAndGivesRequestsTheirGrace() throws Exception {
        Path files = Files.createDirectory(root.resolve("files"));
        List<String> said = java.util.Collections.synchronizedList(new java.util.ArrayList<>());
        FileServer server = TestKeys.serveToAll(List.of(new FileServer.Share("files", files, true, 0)),
                new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), FileServer.Limits.defaults(), said::add,
                TestKeys.SERVER, TestKeys.authorizeAliceAndBob(root.resolve("authorized_keys")), System::currentTimeMillis);
        server.start();
        Client idle = connect(server.port(), TestKeys.ALICE);
        idle.ping();
        long start = System.nanoTime();
        expect(server.stop(5_000), 0);
        long ms = (System.nanoTime() - start) / 1_000_000;
        check(ms < 2_000, "an idle connection held the stop for " + ms + " ms");
        try {
            idle.ping();
            throw new Failure("the idle connection is still open after the stop");
        } catch (IOException closed) {
        }
        Thread.sleep(300); // the connection's own thread ends after the stop returns
        synchronized (said) {
            // Once, not again as "closed: Socket closed" (as Windows reported it).
            expect(said.stream().filter(l -> l.contains("closed")).toList().size(), 1);
        }

        // Again, with an upload in the middle of its data.
        FileServer second = TestKeys.serveToAll(List.of(new FileServer.Share("files", files, true, 0)),
                new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), FileServer.Limits.defaults(), line -> { },
                TestKeys.SERVER, root.resolve("authorized_keys"), System::currentTimeMillis);
        second.start();
        Path big = Files.write(root.resolve("big.bin"), random(4 * 1024 * 1024));
        CountDownLatch inTheMiddle = new CountDownLatch(1), release = new CountDownLatch(1);
        Thread uploader = Thread.ofVirtual().start(() -> {
            try (Client c = connect(second.port(), TestKeys.BOB)) {
                c.upload("files", "big.bin", big, false, false, (done, total) -> {
                    if (done > 0 && done < total) {
                        inTheMiddle.countDown();
                        try {
                            release.await();
                        } catch (InterruptedException e) {
                            Thread.currentThread().interrupt();
                        }
                    }
                });
            } catch (IOException expected) {
                // cut off by the stop
            }
        });
        check(inTheMiddle.await(10, TimeUnit.SECONDS), "the upload never started");
        start = System.nanoTime();
        int cut = second.stop(700);
        ms = (System.nanoTime() - start) / 1_000_000;
        release.countDown();
        uploader.join(10_000);
        expect(cut, 1);
        check(ms >= 650 && ms < 3_000, "the grace was " + ms + " ms, not about 700");
    }

    /**
     * The real program, stopped as Docker stops it (SIGTERM): it exits promptly even with a
     * client connected, and the audit log starts with SERVER_START, ends with SERVER_STOP,
     * verifies, and is anchored up to its last entry.
     */
    void aStoppedServerLeavesItsRecordEndedAndAnchored() throws Exception {
        if (!posix()) throw new Skipped("needs POSIX signals and file permissions");
        Path config = config(0, "audit-anchor anchors", "anchor-every 1000", "anchor-seconds 3600");
        Program server = Program.start("--config=" + config);
        int port = server.port();
        Client client = connect(port, TestKeys.ALICE);
        client.ping();
        long start = System.nanoTime();
        // SIGTERM. Not Process.destroy(): that also closes the pipes, and the child's last lines
        // (its account of the stop) would have nowhere to go.
        server.process.toHandle().destroy();
        check(server.process.waitFor(15, TimeUnit.SECONDS), "the server did not stop within 15 s");
        long ms = (System.nanoTime() - start) / 1_000_000;
        check(ms < 5_000, "an idle client held the stop for " + ms + " ms");
        expect(server.process.exitValue(), 143);
        check(server.await("stopped; no request was cut short", 5), "unexpected output: " + server.output());
        client.close();

        Path log = root.resolve("audit.log");
        AuditLog.Verdict verdict = AuditLog.verify(log);
        check(verdict.intact(), "the audit log does not verify: " + verdict.problem());
        List<String> lines = Files.readAllLines(log, StandardCharsets.UTF_8);
        check(lines.stream().anyMatch(l -> l.contains("\tSERVER_START\t")), "no SERVER_START in " + lines);
        check(lines.get(lines.size() - 1).contains("\tSERVER_STOP\t"), "last entry: " + lines.get(lines.size() - 1));
        expect(AuditLog.verifyAnchors(log, root.resolve("anchors")), null);
        List<String> anchors = Files.readAllLines(root.resolve("anchors"), StandardCharsets.UTF_8);
        expect(Long.parseLong(anchors.get(anchors.size() - 1).split("\t")[1]), verdict.entries());
    }

    /**
     * Shares, grants and keys apply to the next request; the server's own settings only at the
     * next start. An edit to them while it runs must be reported as such, not silently ignored.
     */
    void anEditedServerSettingIsReportedAsNeedingARestart() throws Exception {
        if (!posix()) throw new Skipped("needs POSIX file permissions");
        Path config = config(0);
        Program server = Program.start("--config=" + config);
        try {
            int port = server.port();
            Files.writeString(config, Files.readString(config) + "limit max-connections 3\n");
            try (Client c = connect(port, TestKeys.ALICE)) {
                c.listShares(); // a request reads the file again
            }
            check(server.await("take effect at the next start", 10), "no warning: " + server.output());
            check(Files.readString(root.resolve("audit.log")).contains("CONFIG_WARNING"), "not in the audit log");
        } finally {
            server.stop();
        }
    }

    // ------------------------------------------------------------------ --check-config

    void checkConfigPassesAGoodFileAndNamesEachProblem() throws Exception {
        if (!posix()) throw new Skipped("needs POSIX file permissions");
        Path config = config(0, "health-key " + TestKeys.DIRECTORY.resolve("alice.p12"));
        Program good = Program.start("--config=" + config, "--check-config");
        expect(good.exit(30), 0);
        check(good.said("The configuration is good") && good.said("health key: authorized as alice"), good.output());

        // Three problems at once: each is named, and the check fails.
        Path unauthorized = config(0, "health-key " + TestKeys.DIRECTORY.resolve("mallory.p12"));
        Files.writeString(unauthorized, Files.readString(unauthorized) + "share gone " + root.resolve("no-such-folder") + "\n");
        Files.writeString(root.resolve("audit.log"), "not an audit log\n");
        Program bad = Program.start("--config=" + unauthorized, "--check-config");
        expect(bad.exit(30), 1);
        check(bad.said("PROBLEM  share gone") && bad.said("PROBLEM  health-key") && bad.said("PROBLEM  audit log")
                && bad.said("3 problems"), bad.output());

        // A passphrase others can read: the key check names it.
        Files.delete(root.resolve("audit.log"));
        TestKeys.makeReadableByOthers(root.resolve("passphrase"));
        Program loose = Program.start("--config=" + config, "--check-config");
        expect(loose.exit(30), 1);
        check(loose.said("PROBLEM  key:") && TestKeys.saysHowToMakePrivate(loose.output()), loose.output());
    }

    // ------------------------------------------------------------------ --health

    void healthIsTrueOnlyWhenThisServerAnswers() throws Exception {
        if (!posix()) throw new Skipped("needs POSIX file permissions");
        int free;
        try (java.net.ServerSocket probe = new java.net.ServerSocket(0, 1, InetAddress.getLoopbackAddress())) {
            free = probe.getLocalPort();
        }
        String health = "health-key " + TestKeys.DIRECTORY.resolve("alice.p12");

        // Nothing listening.
        Program nothing = Program.start("--config=" + config(free, health), "--health");
        expect(nothing.exit(30), 1);
        check(nothing.said("unhealthy"), nothing.output());

        // This server.
        Path config = config(0, health);
        Program server = Program.start("--config=" + config);
        try {
            int port = server.port();
            Path pointed = config(port, health);
            Program ok = Program.start("--config=" + pointed, "--health");
            expect(ok.exit(30), 0);
            check(ok.said("healthy: 127.0.0.1, port " + port), ok.output());
        } finally {
            server.stop();
        }

        // Another server on the port, with another key: not this server, so not healthy.
        Path files = Files.createDirectories(root.resolve("files"));
        FileServer impostor = TestKeys.serveToAll(List.of(new FileServer.Share("files", files, true, 0)),
                new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), FileServer.Limits.defaults(), line -> { },
                TestKeys.IMPOSTOR, root.resolve("authorized_keys"), System::currentTimeMillis);
        impostor.start();
        try {
            Program wrong = Program.start("--config=" + config(impostor.port(), health), "--health");
            expect(wrong.exit(30), 1);
            check(wrong.said("unhealthy") && wrong.said(TestKeys.IMPOSTOR.fingerprint()), wrong.output());
        } finally {
            impostor.close();
        }

        // No health key configured.
        Program none = Program.start("--config=" + config(free), "--health");
        expect(none.exit(30), 1);
        check(none.said("no health-key"), none.output());
    }

    // ------------------------------------------------------------------ helpers

    /** A configuration in this test's folder: the test server key, alice and bob, one share. */
    private Path config(int port, String... extra) throws IOException {
        Path passphrase = root.resolve("passphrase");
        if (!Files.exists(passphrase)) {
            Files.writeString(passphrase, new String(TestKeys.PASSPHRASE) + "\n");
            TestKeys.makePrivate(passphrase);
        }
        Path files = Files.createDirectories(root.resolve("files"));
        List<String> lines = new ArrayList<>(List.of(
                "listen 127.0.0.1:" + port,
                "key " + TestKeys.DIRECTORY.resolve("server.p12"),
                "passphrase-file passphrase",
                "authorized-keys " + TestKeys.authorizeAliceAndBob(root.resolve("authorized_keys")),
                "audit-log audit.log",
                "share files " + files,
                "grant * files rw"));
        lines.addAll(List.of(extra));
        return write("portus-" + (++configs) + ".conf", lines.toArray(String[]::new));
    }

    private Path write(String name, String... lines) throws IOException {
        return Files.writeString(root.resolve(name), String.join("\n", lines) + "\n");
    }

    private static Client connect(int port, portus.protocol.tls.Identity who) throws IOException {
        return TlsClient.connect("127.0.0.1", port, who, KnownServers.only(TestKeys.SERVER.fingerprint()), null, 8_000);
    }

    private static byte[] random(int size) {
        byte[] bytes = new byte[size];
        new Random(7).nextBytes(bytes);
        return bytes;
    }

    /** The server program in a child JVM, its output collected as it arrives. */
    private static final class Program {
        final Process process;
        private final StringBuilder out = new StringBuilder();

        private Program(Process process) {
            this.process = process;
            Thread.ofVirtual().start(() -> {
                try (BufferedReader reader = new BufferedReader(new InputStreamReader(process.getInputStream(), StandardCharsets.UTF_8))) {
                    for (String line; (line = reader.readLine()) != null; ) {
                        synchronized (out) {
                            out.append(line).append('\n');
                            out.notifyAll();
                        }
                    }
                } catch (IOException ignored) {
                }
            });
        }

        static Program start(String... args) throws IOException {
            List<String> command = new ArrayList<>(List.of(Path.of(System.getProperty("java.home"), "bin", "java").toString(),
                    "-cp", System.getProperty("java.class.path"), "portus.server.Server"));
            command.addAll(List.of(args));
            ProcessBuilder builder = new ProcessBuilder(command).redirectErrorStream(true);
            builder.environment().putIfAbsent("LC_ALL", "C.UTF-8");
            return new Program(builder.start());
        }

        String output() {
            synchronized (out) {
                return out.toString();
            }
        }

        boolean said(String text) {
            return output().contains(text);
        }

        boolean await(String text, int seconds) throws InterruptedException {
            long end = System.nanoTime() + TimeUnit.SECONDS.toNanos(seconds);
            synchronized (out) {
                while (!out.toString().contains(text)) {
                    long left = TimeUnit.NANOSECONDS.toMillis(end - System.nanoTime());
                    if (left <= 0) return false;
                    out.wait(Math.min(left, 100));
                }
                return true;
            }
        }

        /** The port from "… port N" once the server says it is serving. */
        int port() throws InterruptedException {
            check(await("Server key fingerprint: ", 30), "the server did not start: " + output());
            for (String line : output().split("\n")) {
                if (line.startsWith("Serving over TLS 1.3 on ")) return Integer.parseInt(line.substring(line.lastIndexOf(' ') + 1));
            }
            throw new Failure("no port in: " + output());
        }

        Integer exit(int seconds) throws InterruptedException {
            if (!process.waitFor(seconds, TimeUnit.SECONDS)) {
                process.destroyForcibly();
                return null;
            }
            Thread.sleep(50); // the last lines
            return process.exitValue();
        }

        void stop() throws InterruptedException {
            process.toHandle().destroy(); // SIGTERM, with the output still read
            if (!process.waitFor(15, TimeUnit.SECONDS)) process.destroyForcibly();
        }
    }

    private static boolean posix() {
        return java.nio.file.FileSystems.getDefault().supportedFileAttributeViews().contains("posix");
    }

    // ------------------------------------------------------------------ the runner

    private interface Body {
        void run() throws Exception;
    }

    private void run(String name, Body body) throws IOException {
        root = Files.createTempDirectory("portus-daemon");
        try {
            body.run();
            passed++;
            System.out.printf("  %-58s pass%n", name);
        } catch (Skipped s) {
            skipped++;
            System.out.printf("  %-58s skip  (%s)%n", name, Printable.of(s.getMessage()));
        } catch (Throwable t) {
            failed++;
            System.out.printf("  %-58s FAIL  %s%n", name, Printable.of(t));
        } finally {
            try (var paths = Files.walk(root)) {
                paths.sorted(Comparator.reverseOrder()).forEach(p -> p.toFile().delete());
            }
        }
    }

}
