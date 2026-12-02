package portus.server;

import portus.protocol.Failures;
import portus.protocol.tls.Identity;
import portus.protocol.tls.KnownServers;
import portus.protocol.tls.TlsClient;
import portus.protocol.Client;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.Consumer;

/**
 * The server program: the Portus protocol inside TLS 1.3 ({@link FileServer}), described by one
 * configuration file ({@link ServerConfig} for the server's own settings, {@link Policy} for
 * the shares and who may use them).
 *
 * <pre>
 * Server --config=FILE                   serve
 * Server --config=FILE --check-config    check the file and everything it names; serve nothing
 * Server --config=FILE --health          is the server answering? (for Docker's HEALTHCHECK)
 * </pre>
 *
 * <p>Stopping: on SIGTERM or Ctrl-C the server accepts nothing new, closes connections waiting
 * for their next request, gives requests in progress up to {@code limit stop-grace} seconds,
 * records SERVER_STOP in the audit log, anchors it, and exits. The exit status after a signal is
 * the JVM's: 143 for SIGTERM, 130 for Ctrl-C.
 *
 */
public final class Server {
    private Server() {
    }

    /**
     * What to do with news about the configuration file: every item goes to the server log, and
     * to the audit log as an event. A rejected reload is the one that matters most: the edit
     * someone just made (removing a grant, say) is NOT in force, and they need to know.
     */
    public static Consumer<String> configReporter(AuditLog audit, Consumer<String> log) {
        return news -> {
            boolean rejected = news.contains("NOT reloaded");
            log.accept(rejected ? "ALERT: " + news.toUpperCase(java.util.Locale.ROOT).substring(0, news.indexOf(':')) + news.substring(news.indexOf(':'))
                    : "" + news);
            try {
                audit.record(rejected ? "CONFIG_REJECTED" : news.contains("WARNING") ? "CONFIG_WARNING" : "CONFIG_RELOADED", null, null, null, news);
            } catch (IOException e) {
                log.accept("ALERT: THE AUDIT LOG COULD NOT BE WRITTEN (" + Failures.describe(e) + "). Lost entry: " + news);
            }
        };
    }

    public static void main(String[] args) {
        Path config = null;
        boolean check = false, health = false;
        for (String arg : args) {
            if (arg.startsWith("--config=")) config = Path.of(arg.substring("--config=".length()));
            else if (arg.equals("--check-config")) check = true;
            else if (arg.equals("--health")) health = true;
            else if (arg.startsWith("--")) fail("unknown option " + arg);
            else fail("\"" + arg + "\" is not an option. Everything the server serves is in its configuration file (--config=FILE).");
        }
        if (config == null) {
            config = Path.of("portus.conf");
            if (!Files.isRegularFile(config)) {
                fail("the server needs --config=FILE: where it listens, its key, the authorized keys, the audit log,"
                        + " and the shares and who may use them (no portus.conf in " + Path.of("").toAbsolutePath() + ")");
            }
        }
        if (check && health) fail("--check-config and --health are separate checks; give one");
        ServerConfig settings;
        try {
            settings = ServerConfig.parse(config);
        } catch (IOException e) {
            fail(Failures.describe(e));
            return;
        }
        if (check) System.exit(check(config, settings));
        if (health) System.exit(health(settings));
        serve(config, settings);
    }

    // ------------------------------------------------------------------ serving

    private static void serve(Path config, ServerConfig settings) {
        try {
            Identity identity;
            Policy.FromFile policy;
            AuditLog audit;
            try {
                identity = Identity.load(settings.key(), ServerKeys.passphrase(settings.passphraseFile()));
                audit = new AuditLog(settings.auditLog(), System::currentTimeMillis);
                if (settings.auditAnchor() != null) {
                    audit.anchorTo(settings.auditAnchor(), settings.anchorEvery(), settings.anchorSeconds() * 1000,
                            AuditLog.DEFAULT_ANCHOR_TIMEOUT_MS, System.out::println);
                } else {
                    System.out.println("no audit-anchor in the configuration: entries removed from the end of the audit log can't be detected.");
                }
                policy = new Policy.FromFile(config, watchingServerSettings(config, settings, configReporter(audit, System.out::println)));
            } catch (IOException e) {
                throw new IllegalStateException(Failures.describe(e));
            }
            FileServer server = new FileServer(policy, settings.listen(), settings.limits(), System.out::println,
                    identity, settings.authorizedKeys(), System::currentTimeMillis, audit);
            try {
                server.start();
            } catch (IOException e) {
                // A supervisor must not read "couldn't bind" as a clean stop.
                throw new IllegalStateException("port " + settings.listen().getPort() + ": " + Failures.describe(e));
            }
            String where = describe(settings.listen(), server.port());
            try {
                audit.record("SERVER_START", null, identity.fingerprint(), null, "listening on " + where);
            } catch (IOException e) {
                server.close();
                throw new IllegalStateException("the audit log can't be written: " + Failures.describe(e));
            }
            Runtime.getRuntime().addShutdownHook(new Thread(() -> stop(server, audit, settings.stopGraceSeconds()), "server-stop"));
            System.out.println("Serving over TLS 1.3 on " + where);
            if (settings.listen().getAddress().isLoopbackAddress()) {
                System.out.println("Only this machine can connect. To accept connections from the network: listen 0.0.0.0:" + server.port());
            } else if (settings.listen().getAddress().isAnyLocalAddress()) {
                String addresses = homeNetworkAddresses(server.port());
                if (!addresses.isEmpty()) System.out.println("Other computers on your network can connect to " + addresses);
            }
            System.out.println("Server key fingerprint: " + server.fingerprint());
            System.out.println("To add this server on a device, give it: " + pairing(settings.listen(), server.port(), server.fingerprint()));
            server.awaitClosed();
        } catch (IllegalStateException e) {
            fail(Failures.describe(e));
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    private static final AtomicBoolean STOPPED = new AtomicBoolean();

    /** The shutdown hook: a stop on purpose, put on record and anchored. Runs once. */
    static void stop(FileServer server, AuditLog audit, long graceSeconds) {
        if (!STOPPED.compareAndSet(false, true)) return;
        stopAndRecord(server, audit, graceSeconds, System.out::println);
    }

    /**
     * Stops {@code server} with {@code graceSeconds} for requests in progress, puts the stop on
     * record, anchors the log and closes it. For any program that runs a server (the app's
     * sharing too), so a stop is recorded the same way whoever made it.
     */
    public static void stopAndRecord(FileServer server, AuditLog audit, long graceSeconds, Consumer<String> log) {
        log.accept("stopping");
        int cut;
        try {
            cut = server.stop(graceSeconds * 1000);
        } catch (InterruptedException e) {
            cut = -1;
        }
        String detail = cut < 0 ? "stopped; interrupted while waiting for requests in progress"
                : cut == 0 ? "stopped; no request was cut short"
                : "stopped; " + cut + " request" + (cut == 1 ? "" : "s") + " cut short after " + graceSeconds + " s";
        try {
            audit.record("SERVER_STOP", null, null, null, detail);
            audit.anchorHead();
        } catch (IOException e) {
            log.accept("ALERT: THE AUDIT LOG COULD NOT BE WRITTEN (" + Failures.describe(e) + "). Lost entry: SERVER_STOP " + detail);
        }
        try {
            audit.close();
        } catch (IOException e) {
            log.accept("ALERT: the audit log could not be closed: " + Failures.describe(e));
        }
        log.accept("" + detail);
    }

    /**
     * Reports, once per change, that the server's own settings were edited while it runs: unlike
     * shares, grants and keys, they take effect only at the next start, and the person editing
     * them must not believe otherwise.
     */
    private static Consumer<String> watchingServerSettings(Path config, ServerConfig running, Consumer<String> report) {
        Object[] last = {running};
        return news -> {
            report.accept(news);
            if (!news.startsWith("configuration reloaded")) return;
            Object now;
            try {
                now = ServerConfig.parse(config);
            } catch (IOException e) {
                now = e.getMessage();
                if (!now.equals(last[0])) report.accept("configuration WARNING: the server's own settings have an error,"
                        + " and the running ones stay in force: " + e.getMessage());
                last[0] = now;
                return;
            }
            if (!now.equals(last[0])) {
                last[0] = now;
                if (!now.equals(running)) report.accept("configuration WARNING: the server's own settings (listen, key,"
                        + " audit, limits) changed in " + config + "; they take effect at the next start");
            }
        };
    }

    /**
     * This machine's private IPv4 addresses (192.168.x, 10.x, 172.16-31.x) with the port, as
     * "192.168.4.34:3443", or "" if it has none. Said when the server listens on every address,
     * so nobody has to run ipconfig to find it. Public and
     * IPv6 addresses are left out: this is for a home network.
     */
    public static String homeNetworkAddresses(int port) {
        List<String> found = new java.util.ArrayList<>();
        try {
            for (var face : java.util.Collections.list(java.net.NetworkInterface.getNetworkInterfaces())) {
                if (!face.isUp() || face.isLoopback() || face.isVirtual()) continue;
                for (var address : java.util.Collections.list(face.getInetAddresses())) {
                    if (address instanceof java.net.Inet4Address && address.isSiteLocalAddress()) {
                        found.add(address.getHostAddress() + ":" + port);
                    }
                }
            }
        } catch (java.net.SocketException | RuntimeException e) {
            return "";
        }
        return String.join(", ", found.stream().sorted().distinct().toList());
    }

    /** The pairing code for this server: its address as a device on the network would use it. */
    static portus.protocol.tls.Pairing pairing(InetSocketAddress listen, int port, String fingerprint) {
        String host = listen.getAddress().getHostAddress();
        if (listen.getAddress().isAnyLocalAddress()) {
            String addresses = homeNetworkAddresses(port);
            host = addresses.isEmpty() ? "localhost" : addresses.split(", ")[0].replaceAll(":[0-9]+$", "");
        }
        return new portus.protocol.tls.Pairing(host, port, fingerprint);
    }

    private static String describe(InetSocketAddress listen, int port) {
        String address = listen.getAddress().getHostAddress();
        if (listen.getAddress() instanceof java.net.Inet6Address) address = "[" + address + "]";
        return (listen.getAddress().isAnyLocalAddress() ? "all interfaces (" + address + ")" : address) + ", port " + port;
    }

    // ------------------------------------------------------------------ --check-config

    /**
     * Checks the configuration and everything it names without serving anything, so a change
     * can be tested before the server is restarted with it. Prints one line per check; returns
     * the exit status: 0 if every check passed, 1 otherwise.
     */
    static int check(Path config, ServerConfig settings) {
        return check(config, settings, null, System.out::println).isEmpty() ? 0 : 1;
    }

    /**
     * The same checks, for a program that writes a configuration and has the key's passphrase
     * itself (the app's sharing): the problems, empty if there are none. Each line, ok or
     * not, also goes to {@code out}.
     */
    public static List<String> check(Path config, char[] passphrase, Consumer<String> out) {
        try {
            return check(config, ServerConfig.parse(config), passphrase, out);
        } catch (IOException e) {
            out.accept("PROBLEM  " + Failures.describe(e));
            return List.of(Failures.describe(e));
        }
    }

    private static List<String> check(Path config, ServerConfig settings, char[] givenPassphrase, Consumer<String> out) {
        List<String> problems = new ArrayList<>();
        Consumer<String> ok = line -> out.accept("ok       " + line);
        Consumer<String> problem = line -> {
            out.accept("PROBLEM  " + line);
            problems.add(line);
        };
        try {
            requireUtf8FileNames();
            ok.accept("file names: UTF-8");
        } catch (IllegalStateException e) {
            problem.accept(e.getMessage());
        }
        String reachable = settings.listen().getAddress().isAnyLocalAddress() ? homeNetworkAddresses(settings.listen().getPort()) : "";
        ok.accept("settings: listen " + describe(settings.listen(), settings.listen().getPort())
                + (reachable.isEmpty() ? "" : " (on your network: " + reachable + ")")
                + ", max " + settings.limits().maxConnections() + " connections, "
                + (settings.limits().maxFileSize() == FileServer.Limits.NO_FILE_SIZE_LIMIT ? "no file-size limit"
                        : "files up to " + settings.limits().maxFileSize() + " bytes")
                + ", keeping " + settings.limits().keepFreeBytes() + " bytes free on each share's disk");
        try {
            Policy policy = Policy.parse(config);
            ok.accept("shares: " + policy.all().size());
            for (String warning : policy.warnings()) out.accept("WARNING  " + warning);
            for (FileServer.Share share : policy.all()) {
                if (!Files.isDirectory(share.root())) {
                    problem.accept("share " + share.name() + ": " + share.root() + " is not a folder");
                } else {
                    String rewritten = FileServer.namesRewritten(share.root());
                    if (rewritten != null) problem.accept("share " + share.name() + ": " + rewritten);
                }
            }
        } catch (IOException e) {
            problem.accept(Failures.describe(e));
        }
        char[] passphrase = null;
        try {
            passphrase = givenPassphrase != null ? givenPassphrase : ServerKeys.passphrase(settings.passphraseFile());
            Identity identity = Identity.load(settings.key(), passphrase);
            ok.accept("key: " + settings.key() + ", fingerprint " + identity.fingerprint());
        } catch (IOException e) {
            problem.accept("key: " + Failures.describe(e));
        }
        try {
            List<String> refused = new ArrayList<>();
            Map<String, String> keys = new AuthorizedKeys(settings.authorizedKeys(), refused::addAll).load();
            ok.accept("authorized keys: " + keys.size());
            for (String line : refused) problem.accept("authorized keys: " + line);
            if (settings.healthKey() != null && passphrase != null) {
                String fingerprint = Identity.load(settings.healthKey(), passphrase).fingerprint();
                if (!keys.containsKey(fingerprint)) problem.accept("health-key " + fingerprint + " is not in the authorized keys");
                else ok.accept("health key: authorized as " + keys.get(fingerprint));
            }
        } catch (IOException e) {
            problem.accept("authorized keys or health key: " + Failures.describe(e));
        }
        try {
            if (Files.exists(settings.auditLog())) {
                AuditLog.Verdict verdict = AuditLog.verify(settings.auditLog());
                if (verdict.intact()) ok.accept("audit log: " + verdict.entries() + " entries, chain intact");
                else problem.accept("audit log: " + verdict.problem());
                if (settings.auditAnchor() != null && Files.exists(settings.auditAnchor())) {
                    String anchors = AuditLog.verifyAnchors(settings.auditLog(), settings.auditAnchor());
                    if (anchors == null) ok.accept("audit anchors agree with the log");
                    else problem.accept("audit anchors: " + anchors);
                }
            } else {
                Path folder = settings.auditLog().toAbsolutePath().getParent();
                if (Files.isDirectory(folder) && Files.isWritable(folder)) ok.accept("audit log: will be created in " + folder);
                else problem.accept("audit log: " + folder + " is not a folder the server can write");
            }
        } catch (IOException e) {
            problem.accept("audit log: " + Failures.describe(e));
        }
        out.accept(problems.isEmpty() ? "The configuration is good. (Not checked: whether the port is free.)"
                : problems.size() + " problem" + (problems.size() == 1 ? "" : "s") + "; the server would not start or would not do what this file says.");
        return problems;
    }

    // ------------------------------------------------------------------ --health

    /**
     * Is the server answering? Connects as the health key, requires the server to prove the key
     * in the configuration (not just any TLS server on the port), completes the Portus handshake and
     * a PING. Returns the exit status: 0 healthy, 1 not. Every check is a connection, so it is in
     * the audit log like any other.
     */
    static int health(ServerConfig settings) {
        if (settings.healthKey() == null) {
            System.out.println("unhealthy: no health-key in the configuration");
            return 1;
        }
        try {
            char[] passphrase = ServerKeys.passphrase(settings.passphraseFile());
            String expected = Identity.load(settings.key(), passphrase).fingerprint();
            Identity me = Identity.load(settings.healthKey(), passphrase);
            InetSocketAddress target = settings.reachableLocally();
            try (Client client = TlsClient.connect(target.getAddress().getHostAddress(), target.getPort(), me,
                    KnownServers.only(expected), null, 5_000)) {
                client.ping();
            }
            System.out.println("healthy: " + describe(settings.listen(), settings.listen().getPort()));
            return 0;
        } catch (IOException | RuntimeException e) {
            System.out.println("unhealthy: " + Failures.describe(e));
            return 1;
        }
    }

    private static void fail(String why) {
        System.out.println("Unable to start the server: " + why);
        System.exit(1);
    }

    /**
     * Refuses to run when the JVM can't represent non-ASCII file names. On Linux and other Unix
     * systems the JVM encodes file names with the locale's charset ({@code sun.jnu.encoding});
     * under a C/POSIX locale that is ASCII, every non-ASCII name fails to resolve, and clients
     * would be refused for a reason that has nothing to do with them. Windows is exempt:
     * the JVM uses its UTF-16 file APIs there, whatever the code page. Throws
     * IllegalStateException, not IOException, so no caller mistakes it for a port in use.
     */
    static void requireUtf8FileNames() {
        if (System.getProperty("os.name", "").startsWith("Windows")) return;
        String encoding = System.getProperty("sun.jnu.encoding", "");
        boolean utf8;
        try {
            utf8 = java.nio.charset.Charset.forName(encoding).equals(java.nio.charset.StandardCharsets.UTF_8);
        } catch (IllegalArgumentException unknown) {
            utf8 = false;
        }
        if (!utf8) {
            throw new IllegalStateException("file names must be UTF-8, but this JVM encodes them as \""
                    + encoding + "\". Start it with a UTF-8 locale, for example LC_ALL=C.UTF-8.");
        }
    }
}
