package portus;

import portus.TestRun.Skipped;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.TimeUnit;

import static portus.TestRun.check;
import static portus.TestRun.expect;

/**
 * The server program starts only when it can serve correctly, and says why when it can't. Each
 * test runs the real {@code Server.main} in a child JVM: its exit status and output are only
 * visible from outside, and a JVM's file-name encoding is fixed when it starts.
 */
public final class ServerStartTest {
    /** What the server prints once it is serving. */
    private static final String STARTED = "Server key fingerprint: ";

    private Path dir;

    private void setUp() throws IOException {
        dir = Files.createTempDirectory("portus-start");
    }

    private void tearDown() throws IOException {
        try (var paths = Files.walk(dir)) {
            paths.sorted(Comparator.reverseOrder()).forEach(p -> p.toFile().delete());
        }
    }

    void exitsNonZeroWhenThePortIsTaken() throws Exception {
        try (ServerSocket taken = new ServerSocket(0, 1, InetAddress.getLoopbackAddress())) {
            Run run = runServer(null, taken.getLocalPort(), 20);
            check(run.exitCode != -1, "the server kept running on a port it couldn't bind; output: " + run.output);
            check(run.output.contains("Unable to start the server: port " + taken.getLocalPort()), "unexpected output: " + run.output);
            expect(run.exitCode, 1);
        }
    }

    void startsWithUtf8FileNames() throws Exception {
        onlyWhereTheLocaleChoosesTheEncoding();
        Run run = runServer("C.UTF-8", 0, 30);
        check(run.exitCode == -1 && run.output.contains(STARTED), "exit " + run.exitCode + ", output: " + run.output.strip());
    }

    void refusesToStartWithoutUtf8FileNames() throws Exception {
        String encoding = nonUtf8EncodingUnderC();
        Run run = runServer("C", 0, 30);
        check(run.exitCode == 1 && run.output.contains("file names must be UTF-8")
                && run.output.contains(encoding) && !run.output.contains(STARTED),
                "exit " + run.exitCode + ", output: " + run.output.strip());
    }

    /** --check-config must not call a configuration good that the server would refuse to start with. */
    void checkConfigReportsANonUtf8Locale() throws Exception {
        nonUtf8EncodingUnderC();
        List<String> args = new ArrayList<>(TestKeys.serverProgram(dir, 0));
        args.add("--check-config");
        Process p = start("C", "portus.server.Server", args.toArray(String[]::new));
        String out = new String(p.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
        p.waitFor(30, TimeUnit.SECONDS);
        check(p.exitValue() == 1 && out.contains("PROBLEM  file names must be UTF-8") && !out.contains("The configuration is good"),
                "exit " + p.exitValue() + ", output: " + out.strip());
    }

    // ------------------------------------------------------------------ helpers

    private record Run(int exitCode, String output) {}

    /** On macOS and Windows file names are always Unicode, whatever the locale. */
    private static void onlyWhereTheLocaleChoosesTheEncoding() {
        String os = System.getProperty("os.name", "").toLowerCase(Locale.ROOT);
        if (os.contains("mac") || os.contains("windows")) throw new Skipped("file names are always Unicode on " + os);
    }

    /** The file-name encoding under the C locale, or a skip where that is UTF-8 anyway. */
    private static String nonUtf8EncodingUnderC() throws Exception {
        onlyWhereTheLocaleChoosesTheEncoding();
        Process p = start("C", null, "-XshowSettings:properties", "-version");
        String out = new String(p.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
        p.waitFor(30, TimeUnit.SECONDS);
        for (String line : out.split("\n")) {
            line = line.strip();
            if (line.startsWith("sun.jnu.encoding = ")) {
                String encoding = line.substring("sun.jnu.encoding = ".length());
                if (encoding.equalsIgnoreCase("UTF-8")) throw new Skipped("this JDK encodes file names as UTF-8 even under the C locale");
                return encoding;
            }
        }
        return "unknown";
    }

    /**
     * Runs Server.main until it exits, says it is serving, or {@code waitSeconds} pass. Exit code
     * -1 means it was still running.
     */
    private Run runServer(String locale, int port, int waitSeconds) throws Exception {
        Process p = start(locale, "portus.server.Server", TestKeys.serverProgram(dir, port).toArray(String[]::new));
        // Read output as it arrives: once the process is destroyed its stream is closed.
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        Thread reader = Thread.ofVirtual().start(() -> {
            try {
                byte[] buffer = new byte[4096];
                for (int n; (n = p.getInputStream().read(buffer)) >= 0; ) {
                    synchronized (out) {
                        out.write(buffer, 0, n);
                    }
                }
            } catch (IOException ignored) {
                // the process ended
            }
        });
        long end = System.nanoTime() + TimeUnit.SECONDS.toNanos(waitSeconds);
        boolean exited = false;
        while (System.nanoTime() < end) {
            if (p.waitFor(50, TimeUnit.MILLISECONDS)) {
                exited = true;
                break;
            }
            synchronized (out) {
                if (out.toString(StandardCharsets.UTF_8).contains(STARTED)) break;
            }
        }
        if (!exited) {
            p.destroy();
            p.waitFor(5, TimeUnit.SECONDS);
        }
        reader.join(5_000);
        synchronized (out) {
            return new Run(exited ? p.exitValue() : -1, out.toString(StandardCharsets.UTF_8));
        }
    }

    /** A child JVM on this classpath; with a locale, only that locale is set. */
    private static Process start(String locale, String mainClass, String... args) throws IOException {
        List<String> command = new ArrayList<>();
        command.add(Path.of(System.getProperty("java.home"), "bin", "java").toString());
        command.add("-Dstdout.encoding=UTF-8");
        if (mainClass != null) {
            command.add("-cp");
            command.add(System.getProperty("java.class.path"));
            command.add(mainClass);
        }
        command.addAll(List.of(args));
        ProcessBuilder builder = new ProcessBuilder(command).redirectErrorStream(true);
        builder.environment().remove("JAVA_TOOL_OPTIONS"); // it makes the JVM print a banner
        if (locale != null) {
            builder.environment().keySet().removeIf(k -> k.equals("LANG") || k.startsWith("LC_"));
            builder.environment().put("LC_ALL", locale);
        }
        return builder.start();
    }

    public static void main(String[] args) throws Exception {
        TestRun.run(ServerStartTest.class, args);
    }
}
