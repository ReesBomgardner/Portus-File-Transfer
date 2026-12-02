package portus.workbench.protocol;

import portus.protocol.Failures;
import portus.protocol.tls.Identity;
import portus.protocol.tls.KnownServers;
import portus.protocol.tls.TlsClient;
import portus.protocol.FrameTap;
import portus.protocol.Client;
import portus.server.AuditLog;
import portus.server.AuthorizedKeys;
import portus.server.Policy;
import portus.server.Server;
import portus.server.ServerConfig;
import portus.server.FileServer;
import portus.workbench.model.SharingSettings;

import java.io.IOException;
import java.net.BindException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Consumer;

/**
 * This Computer, shared: the server described by the app's sharing
 * files, run inside the app's window for as long as sharing is on. It is the
 * server {@code portus-server --config} would run from the same files, with one addition: the
 * app's own key, made when sharing starts and kept in memory only, is accepted as
 * {@link SharingSettings#APP_USER} and granted every folder, so the app shows them all.
 *
 * <p>Like the server started from a terminal it records its start, its stop and everything
 * done in the audit log, and it re-reads the folders, grants and devices as they change: a
 * device removed in Settings is cut off within a second.
 */
public final class SharingServer implements AutoCloseable {
    private static final int TIMEOUT_MS = 8_000;
    /** How long turning sharing off waits for requests in progress: a transfer cut short resumes later. */
    private static final long STOP_GRACE_SECONDS = 2;

    /** The port is in use by another program; {@link #free} is the next one that is not, or 0. */
    public static final class PortTaken extends IOException {
        public final int port;
        public final int free;

        PortTaken(int port, int free) {
            super("port " + port + " is in use by another program");
            this.port = port;
            this.free = free;
        }
    }

    private final FileServer server;
    private final AuditLog audit;
    private final Policy.FromFile policy;
    private final Identity app;
    private final KnownServers pin;
    private final int port;
    private final boolean homeNetwork;
    private final Consumer<String> log;
    private boolean closed;

    private SharingServer(FileServer server, AuditLog audit, Policy.FromFile policy, Identity app, int port, boolean homeNetwork,
                          Consumer<String> log) {
        this.server = server;
        this.audit = audit;
        this.policy = policy;
        this.app = app;
        this.pin = KnownServers.only(server.fingerprint());
        this.port = port;
        this.homeNetwork = homeNetwork;
        this.log = log;
    }

    /**
     * Starts serving what {@code settings} describe, proving itself with {@code key} (the
     * server key, already unlocked). Throws {@link PortTaken} if the port is in use.
     */
    public static SharingServer start(SharingSettings settings, Identity key, Consumer<String> log) throws IOException {
        if (!java.nio.file.Files.exists(settings.config())) settings.save();
        ServerConfig config = ServerConfig.parse(settings.config());
        AuditLog audit = new AuditLog(config.auditLog(), System::currentTimeMillis);
        FileServer server = null;
        try {
            if (config.auditAnchor() != null) {
                audit.anchorTo(config.auditAnchor(), config.anchorEvery(), config.anchorSeconds() * 1000,
                        AuditLog.DEFAULT_ANCHOR_TIMEOUT_MS, log);
            }
            Policy.FromFile policy = new Policy.FromFile(settings.config(), Server.configReporter(audit, log));
            Identity app = Identity.ephemeral(SharingSettings.APP_USER);
            AuthorizedKeys keys = AuthorizedKeys.withExtra(config.authorizedKeys(),
                    Map.of(app.fingerprint(), SharingSettings.APP_USER), refused -> {
                        for (String line : refused) {
                            log.accept("ALERT: AUTHORIZED KEYS: " + line + ". THIS LINE AUTHORIZES NOBODY.");
                            try {
                                audit.record("KEYS_REJECTED", null, null, null, line);
                            } catch (IOException e) {
                                log.accept("ALERT: the audit log could not be written: " + Failures.describe(e));
                            }
                        }
                    });
            server = new FileServer(policy, config.listen(), config.limits(), log, key, keys, System::currentTimeMillis, audit);
            try {
                server.start();
            } catch (BindException e) {
                throw new PortTaken(config.listen().getPort(), freePortAfter(config.listen()));
            }
            audit.record("SERVER_START", null, key.fingerprint(), null, "listening on "
                    + config.listen().getAddress().getHostAddress() + ", port " + server.port() + " (the app's sharing)");
            return new SharingServer(server, audit, policy, app, server.port(), settings.homeNetwork(), log);
        } catch (IOException | RuntimeException e) {
            if (server != null) server.close();
            try {
                audit.close();
            } catch (IOException ignored) {
            }
            throw e;
        }
    }

    /**
     * Makes a new server key in place of the old one, which is gone afterwards: for a forgotten
     * passphrase, or a key that may have been copied. The new key is made beside the old and
     * moved over it in one step, so there is always one whole key file. Every device then
     * refuses this computer until it accepts the new key (it removes the server from its list
     * and connects again).
     */
    public static Identity replaceServerKey(SharingSettings settings, char[] passphrase) throws IOException {
        java.nio.file.Path key = settings.serverKey();
        java.nio.file.Path made = key.resolveSibling(".server.p12.new");
        java.nio.file.Files.deleteIfExists(made);
        java.nio.file.Files.createDirectories(key.toAbsolutePath().getParent());
        Identity fresh = portus.protocol.tls.Keygen.create(made, passphrase, "server");
        try {
            java.nio.file.Files.move(made, key, java.nio.file.StandardCopyOption.ATOMIC_MOVE,
                    java.nio.file.StandardCopyOption.REPLACE_EXISTING);
        } catch (java.nio.file.AtomicMoveNotSupportedException e) {
            java.nio.file.Files.move(made, key, java.nio.file.StandardCopyOption.REPLACE_EXISTING);
        }
        return fresh;
    }

    /** The first port after the one taken that can be listened on, or 0 if none of the next 50 can. */
    static int freePortAfter(InetSocketAddress taken) {
        for (int port = taken.getPort() + 1; port <= Math.min(65_535, taken.getPort() + 50); port++) {
            try (ServerSocket probe = new ServerSocket()) {
                probe.bind(new InetSocketAddress(taken.getAddress(), port));
                return port;
            } catch (IOException ignored) {
                // taken too
            }
        }
        return 0;
    }

    public int port() {
        return port;
    }

    public boolean homeNetwork() {
        return homeNetwork;
    }

    public String fingerprint() {
        return server.fingerprint();
    }

    /** What other devices type to reach it: "192.168.4.34:3443", or the loopback address when it is this computer's only. */
    public String address() {
        if (!homeNetwork) return InetAddress.getLoopbackAddress().getHostAddress() + ":" + port;
        String found = Server.homeNetworkAddresses(port);
        return found.isEmpty() ? "no home network address found (port " + port + ")" : found;
    }

    /** The settings were just written: their folders and grants apply to the next request, whatever the file's times say. */
    public void reload() {
        policy.reload();
    }

    /** The devices with a connection open, each once. The app's own connections are not counted. */
    public Set<String> devicesConnected() {
        Set<String> devices = new HashSet<>(server.connectedUsers());
        devices.remove(SharingSettings.APP_USER);
        return devices;
    }

    /** Requests of other devices in progress now: transfers, mostly. */
    public int transfersRunning() {
        List<String> busy = server.busyUsers();
        busy.removeIf(SharingSettings.APP_USER::equals);
        return busy.size();
    }

    /** Rises with every change another device (or the app) makes to a shared folder. */
    public long changesMade() {
        return server.changesMade();
    }

    /** How the app reaches it: over the loopback address, accepting this server's key and no other. */
    public Engine.Link link() {
        String host = InetAddress.getLoopbackAddress().getHostAddress();
        return new Engine.Link() {
            @Override
            public Client connect(FrameTap tap) throws IOException {
                return TlsClient.connect(host, port, app, pin, null, TIMEOUT_MS, tap);
            }

            @Override
            public String host() {
                return host;
            }

            @Override
            public int port() {
                return port;
            }

            @Override
            public boolean local() {
                return true;
            }

            @Override
            public String security() {
                return "Encrypted with TLS 1.3. This computer's server key: " + fingerprint() + ".";
            }
        };
    }

    /** Stops listening, closes every connection (after up to two seconds for requests in progress), and records the stop. */
    @Override
    public synchronized void close() {
        if (closed) return;
        closed = true;
        Server.stopAndRecord(server, audit, STOP_GRACE_SECONDS, log);
    }

    public synchronized boolean isClosed() {
        return closed;
    }
}
