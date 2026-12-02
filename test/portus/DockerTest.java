package portus;

import portus.TestRun.Failure;
import portus.protocol.tls.KnownServers;
import portus.protocol.tls.TlsClient;
import portus.protocol.Client;
import portus.server.AuditLog;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Random;
import java.util.concurrent.TimeUnit;

import static portus.TestRun.check;
import static portus.TestRun.expect;

/**
 * The container image, built from the Dockerfile and checked as it runs: what the image holds,
 * the user and restrictions it runs under, a whole session through it, its health check, a stop
 * as Docker does it, and a restart. Needs Docker; run with {@code make docker-test}.
 *
 * <p>The tests run in order and share one container: each depends on the ones before it.
 */
public final class DockerTest {
    private static final String IMAGE = System.getProperty("portus.image", "portus-server:test");
    private static final String NAME = "portus-server-test";
    private static int passed, failed;
    private static boolean stop;

    private final Path root = Path.of("build", "docker-test").toAbsolutePath();
    private final Path config = root.resolve("config"), state = root.resolve("state"), data = root.resolve("data"),
            passphrase = root.resolve("secrets").resolve("passphrase");
    private String uid, gid;
    private int port;

    public static void main(String[] args) throws Exception {
        DockerTest t = new DockerTest();
        if (docker(30, "version", "--format", "{{.Server.Version}}").exit != 0) {
            System.out.println("Docker is not running (docker version failed). Start it and try again.");
            System.exit(1);
        }
        try {
            t.prepare();
            t.run("theImageBuilds", t::theImageBuilds);
            t.run("theImageIsSmallAndRunsAsNobodyInParticular", t::theImageIsSmallAndRunsAsNobodyInParticular);
            t.run("theImageHasNoShellNoOpenSslAndOnlyTheModulesTheServerUses", t::theImageHasNoShellNoOpenSslAndOnlyTheModulesTheServerUses);
            t.run("theConfigurationChecksInsideTheImage", t::theConfigurationChecksInsideTheImage);
            t.run("aLoosePassphraseFileIsRefusedInsideTheImage", t::aLoosePassphraseFileIsRefusedInsideTheImage);
            t.run("itStartsReadOnlyWithoutCapabilitiesAsTheGivenUser", t::itStartsReadOnlyWithoutCapabilitiesAsTheGivenUser);
            t.run("aWholeSessionWorksThroughTheContainer", t::aWholeSessionWorksThroughTheContainer);
            t.run("itBecomesHealthy", t::itBecomesHealthy);
            t.run("aStopIsRecordedAndARestartKeepsTheKey", t::aStopIsRecordedAndARestartKeepsTheKey);
            t.run("theComposeFileIsValid", t::theComposeFileIsValid);
        } finally {
            docker(60, "rm", "-f", NAME);
        }
        System.out.printf("%n%d passed, %d failed%n", passed, failed);
        System.exit(failed == 0 ? 0 : 1);
    }

    // ------------------------------------------------------------------ the image

    void theImageBuilds() throws Exception {
        Result built = docker(1800, "build", "-t", IMAGE, ".");
        if (built.exit != 0) {
            stop = true;
            throw new Failure("docker build failed:\n" + tail(built.out, 40));
        }
        Result digests = docker(30, "image", "inspect", "--format", "{{.Id}}", IMAGE);
        System.out.println("      image " + digests.out.strip());
    }

    void theImageIsSmallAndRunsAsNobodyInParticular() throws Exception {
        String user = docker(30, "image", "inspect", "--format", "{{.Config.User}}", IMAGE).out.strip();
        expect(user, "65532:65532");
        String env = docker(30, "image", "inspect", "--format", "{{json .Config.Env}}", IMAGE).out;
        check(env.contains("LC_ALL=C.UTF-8"), "no UTF-8 locale in " + env);
        String health = docker(30, "image", "inspect", "--format", "{{json .Config.Healthcheck}}", IMAGE).out;
        check(health.contains("--health"), "no health check: " + health);
        String ports = docker(30, "image", "inspect", "--format", "{{json .Config.ExposedPorts}}", IMAGE).out;
        check(ports.contains("3443/tcp"), "port not exposed: " + ports);
        long size = Long.parseLong(docker(30, "image", "inspect", "--format", "{{.Size}}", IMAGE).out.strip());
        System.out.printf("      image size %.1f MB%n", size / 1e6);
        check(size < 150_000_000L, "the image is " + size + " bytes");
    }

    void theImageHasNoShellNoOpenSslAndOnlyTheModulesTheServerUses() throws Exception {
        Result shell = docker(60, "run", "--rm", "--entrypoint", "/bin/sh", IMAGE, "-c", "true");
        check(shell.exit != 0, "the image has a shell");
        Result created = docker(60, "create", IMAGE);
        expect(created.exit, 0);
        String id = tail(created.out, 1).strip();
        try {
            String files = command("sh", "-c", "docker export " + id + " | tar -t");
            check(files.contains("app/jre/bin/java"), "could not list the image's files:\n" + tail(files, 5));
            List<String> openssl = files.lines().filter(f -> f.matches(".*/lib(ssl|crypto)\\.so.*")).toList();
            check(openssl.isEmpty(), "the image carries OpenSSL, which the server never loads: " + openssl);
        } finally {
            docker(30, "rm", id);
        }
        Result modules = docker(60, "run", "--rm", "--entrypoint", "/app/jre/bin/java", IMAGE, "--list-modules");
        expect(modules.exit, 0);
        List<String> names = modules.out.lines().filter(l -> l.contains("@")).map(l -> l.substring(0, l.indexOf('@'))).sorted().toList();
        expect(names, List.of("java.base", "jdk.crypto.ec"));
    }

    // ------------------------------------------------------------------ running it

    void theConfigurationChecksInsideTheImage() throws Exception {
        Result checked = runOnce("--config=/config/portus.conf", "--check-config");
        check(checked.exit == 0 && checked.out.contains("The configuration is good"), "exit " + checked.exit + ":\n" + checked.out);
    }

    /**
     * The passphrase file's permissions as the container sees them through the mount. The loose
     * file is a separate one, made loose from the start: changing the mode of a file a container
     * has already seen is not reliable evidence on Docker Desktop, whose file sharing showed the
     * old mode for a while afterwards and broke every later test here.
     */
    void aLoosePassphraseFileIsRefusedInsideTheImage() throws Exception {
        Path loose = passphrase.resolveSibling("passphrase-loose");
        Files.deleteIfExists(loose);
        Files.createFile(loose, PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-r--r--")));
        Files.writeString(loose, new String(TestKeys.PASSPHRASE) + "\n");
        Files.setPosixFilePermissions(loose, PosixFilePermissions.fromString("rw-r--r--"));
        Result refused = runOnce(loose, "--config=/config/portus.conf", "--check-config");
        if (refused.out.contains("The configuration is good")) {
            // The image has no shell; ask a small image that has one what the mount shows.
            String seen = docker(120, "run", "--rm", "--quiet", "--user", uid + ":" + gid, "-v", loose + ":/p:ro",
                    "busybox", "stat", "-c", "mode %A, owner %u:%g", "/p").out.strip();
            throw new Failure("the host file is rw-r--r-- and passed the owner-only check; a second container sees: " + seen);
        }
        check(refused.exit != 0 && refused.out.contains("chmod 600"), "exit " + refused.exit + ":\n" + refused.out);
    }

    void itStartsReadOnlyWithoutCapabilitiesAsTheGivenUser() throws Exception {
        docker(60, "rm", "-f", NAME);
        List<String> command = new ArrayList<>(List.of("run", "-d", "--name", NAME, "-p", "127.0.0.1::3443",
                "--health-interval", "2s", "--health-start-period", "3s"));
        command.addAll(restrictions());
        command.addAll(mounts());
        command.add(IMAGE);
        Result started = docker(120, command.toArray(String[]::new));
        if (started.exit != 0) {
            stop = true;
            throw new Failure("docker run failed:\n" + started.out);
        }
        String said = awaitLog("Server key fingerprint: ", 60);
        check(said.contains("Server key fingerprint: " + TestKeys.SERVER.fingerprint()), "another key, or no start:\n" + said);
        port = hostPort();
        String settings = docker(30, "inspect", "--format",
                "{{.Config.User}}|{{.HostConfig.ReadonlyRootfs}}|{{.HostConfig.CapDrop}}|{{.HostConfig.SecurityOpt}}", NAME).out.strip();
        String[] parts = settings.split("\\|");
        expect(parts[0], uid + ":" + gid);
        expect(parts[1], "true");
        check(parts[2].contains("ALL"), "capabilities kept: " + parts[2]);
        check(parts[3].contains("no-new-privileges"), "no-new-privileges missing: " + parts[3]);
        if (uid.equals("0")) System.out.println("      WARNING: the test runs as root, so the container did too");
    }

    /** As a client on this machine would use it: TLS, the pinned key, a non-ASCII name, bytes intact. */
    void aWholeSessionWorksThroughTheContainer() throws Exception {
        byte[] content = new byte[3 * 1024 * 1024 + 17];
        new Random(5).nextBytes(content);
        Path local = Files.createDirectories(root.resolve("local"));
        Path source = Files.write(local.resolve("source.bin"), content);
        String name = "café 日本.bin";
        try (Client c = connect()) {
            expect(c.listShares().get(0).name(), "files");
            c.upload("files", name, source, false, false);
            c.download("files", name, local.resolve("back.bin"), false);
        }
        check(java.util.Arrays.equals(Files.readAllBytes(local.resolve("back.bin")), content), "the bytes changed on the way");
        check(Files.exists(data.resolve("files").resolve(name)), "not stored under its name on the host: "
                + String.join(", ", list(data.resolve("files"))));
        Object owner = Files.getAttribute(data.resolve("files").resolve(name), "unix:uid");
        expect(String.valueOf(owner), uid);
    }

    void itBecomesHealthy() throws Exception {
        long end = System.nanoTime() + TimeUnit.SECONDS.toNanos(90);
        String status = "";
        while (System.nanoTime() < end) {
            status = docker(30, "inspect", "--format", "{{.State.Health.Status}}", NAME).out.strip();
            if (status.equals("healthy")) return;
            Thread.sleep(1_000);
        }
        throw new Failure("health is \"" + status + "\" after 90 s: "
                + docker(30, "inspect", "--format", "{{json .State.Health.Log}}", NAME).out);
    }

    /** As Docker stops it: SIGTERM, then the record; started again, the same key answers. */
    void aStopIsRecordedAndARestartKeepsTheKey() throws Exception {
        Result stopped = docker(60, "stop", "-t", "10", NAME);
        expect(stopped.exit, 0);
        expect(docker(30, "inspect", "--format", "{{.State.ExitCode}}", NAME).out.strip(), "143");
        check(docker(30, "logs", NAME).out.contains("stopped; no request was cut short"), "no stop in the log");
        Path log = state.resolve("audit.log");
        AuditLog.Verdict verdict = AuditLog.verify(log);
        check(verdict.intact(), "the audit log does not verify: " + verdict.problem());
        List<String> lines = Files.readAllLines(log, StandardCharsets.UTF_8);
        check(lines.get(lines.size() - 1).contains("\tSERVER_STOP\t"), "last entry: " + lines.get(lines.size() - 1));
        expect(AuditLog.verifyAnchors(log, state.resolve("anchors")), null);

        expect(docker(60, "start", NAME).exit, 0);
        awaitLogCount("Server key fingerprint: ", 2, 60);
        port = hostPort();
        try (Client c = connect()) { // pinned to the key it had before
            check(c.listAll("files").stream().anyMatch(f -> f.name().equals("café 日本.bin")), "the file is gone after the restart");
        }
    }

    void theComposeFileIsValid() throws Exception {
        Result compose = docker(60, "compose", "-f", "deploy/compose.yaml", "config", "--quiet");
        if (compose.out.contains("is not a docker command")) {
            System.out.println("      (docker compose is not installed; not checked)");
            return;
        }
        check(compose.exit == 0, "docker compose config failed:\n" + compose.out);
    }

    // ------------------------------------------------------------------ the fixture

    /** A server's files as compose.yaml lays them out, owned by whoever runs the test. */
    private void prepare() throws IOException, InterruptedException {
        delete(root);
        Files.createDirectories(config);
        Files.createDirectories(state);
        Files.createDirectories(data.resolve("files"));
        Files.createDirectories(passphrase.getParent());
        uid = command("id", "-u").strip();
        gid = command("id", "-g").strip();
        Files.writeString(passphrase, new String(TestKeys.PASSPHRASE) + "\n");
        Files.setPosixFilePermissions(passphrase, PosixFilePermissions.fromString("rw-------"));
        for (String[] key : List.of(new String[]{"server.p12", "server.p12"}, new String[]{"bob.p12", "health.p12"})) {
            Path copy = Files.copy(TestKeys.DIRECTORY.resolve(key[0]), config.resolve(key[1]), StandardCopyOption.REPLACE_EXISTING);
            Files.setPosixFilePermissions(copy, PosixFilePermissions.fromString("rw-------"));
        }
        TestKeys.authorizeAliceAndBob(config.resolve("authorized_keys"));
        Files.writeString(config.resolve("portus.conf"), String.join("\n",
                "listen 0.0.0.0:3443",
                "key server.p12",
                "passphrase-file /run/secrets/passphrase",
                "authorized-keys authorized_keys",
                "health-key health.p12",
                "audit-log /state/audit.log",
                "audit-anchor /state/anchors",
                "share files /data/files",
                "grant * files rw", ""));
    }

    private List<String> restrictions() {
        return List.of("--user", uid + ":" + gid, "--read-only", "--tmpfs", "/tmp", "--cap-drop", "ALL",
                "--security-opt", "no-new-privileges");
    }

    private List<String> mounts() {
        return mounts(passphrase);
    }

    private List<String> mounts(Path passphrase) {
        return List.of("-v", config + ":/config:ro", "-v", state + ":/state", "-v", data + ":/data",
                "-v", passphrase + ":/run/secrets/passphrase:ro");
    }

    /** The image's program once, with the fixture mounted, until it exits. */
    private Result runOnce(String... args) throws Exception {
        return runOnce(passphrase, args);
    }

    private Result runOnce(Path passphrase, String... args) throws Exception {
        String name = NAME + "-once";
        docker(60, "rm", "-f", name);
        List<String> command = new ArrayList<>(List.of("run", "--rm", "--name", name));
        command.addAll(restrictions());
        command.addAll(mounts(passphrase));
        command.add(IMAGE);
        command.addAll(List.of(args));
        Result result = docker(60, command.toArray(String[]::new));
        if (result.exit == -1) {
            String said = docker(30, "logs", name).out;
            docker(60, "rm", "-f", name);
            return new Result(-1, result.out + "\nthe container said:\n" + tail(said, 30));
        }
        return result;
    }

    private Client connect() throws IOException {
        return TlsClient.connect("127.0.0.1", port, TestKeys.ALICE, KnownServers.only(TestKeys.SERVER.fingerprint()), null, 10_000);
    }

    private int hostPort() throws Exception {
        String mapped = docker(30, "port", NAME, "3443/tcp").out.strip().lines().findFirst().orElse("");
        return Integer.parseInt(mapped.substring(mapped.lastIndexOf(':') + 1));
    }

    private String awaitLog(String text, int seconds) throws Exception {
        return awaitLogCount(text, 1, seconds);
    }

    private String awaitLogCount(String text, int times, int seconds) throws Exception {
        long end = System.nanoTime() + TimeUnit.SECONDS.toNanos(seconds);
        String out = "";
        while (System.nanoTime() < end) {
            out = docker(30, "logs", NAME).out;
            if (out.split(java.util.regex.Pattern.quote(text), -1).length - 1 >= times) return out;
            Thread.sleep(500);
        }
        throw new Failure("\"" + text + "\" not in the log after " + seconds + " s:\n" + tail(out, 30));
    }

    // ------------------------------------------------------------------ running docker

    private record Result(int exit, String out) {
    }

    private static Result docker(int seconds, String... args) throws IOException, InterruptedException {
        List<String> command = new ArrayList<>(List.of("docker"));
        command.addAll(List.of(args));
        Process p = new ProcessBuilder(command).redirectErrorStream(true).start();
        byte[][] out = new byte[1][];
        Thread reader = Thread.ofVirtual().start(() -> {
            try {
                out[0] = p.getInputStream().readAllBytes();
            } catch (IOException e) {
                out[0] = new byte[0];
            }
        });
        if (!p.waitFor(seconds, TimeUnit.SECONDS)) {
            p.destroyForcibly();
            reader.join(5_000);
            return new Result(-1, "timed out after " + seconds + " s: docker " + String.join(" ", args));
        }
        reader.join(10_000);
        return new Result(p.exitValue(), new String(out[0] == null ? new byte[0] : out[0], StandardCharsets.UTF_8));
    }

    private static String command(String... args) throws IOException, InterruptedException {
        Process p = new ProcessBuilder(args).redirectErrorStream(true).start();
        String out = new String(p.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
        p.waitFor();
        return out;
    }

    private static String tail(String text, int lines) {
        List<String> all = text.lines().toList();
        return String.join("\n", all.subList(Math.max(0, all.size() - lines), all.size()));
    }

    private static List<String> list(Path dir) throws IOException {
        try (var files = Files.list(dir)) {
            return files.map(f -> f.getFileName().toString()).toList();
        }
    }

    private static void delete(Path dir) throws IOException {
        if (!Files.exists(dir)) return;
        try (var paths = Files.walk(dir)) {
            paths.sorted(Comparator.reverseOrder()).forEach(p -> p.toFile().delete());
        }
    }

    // ------------------------------------------------------------------ the runner

    private interface Body {
        void run() throws Exception;
    }

    private void run(String name, Body body) {
        if (stop) {
            failed++;
            System.out.printf("  %-56s not run (an earlier step failed)%n", name);
            return;
        }
        try {
            body.run();
            passed++;
            System.out.printf("  %-56s pass%n", name);
        } catch (Throwable t) {
            failed++;
            System.out.printf("  %-56s FAIL  %s%n", name, t.getMessage() == null ? t : t.getMessage());
        }
    }

}
