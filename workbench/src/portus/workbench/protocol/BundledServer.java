package portus.workbench.protocol;

import portus.protocol.tls.Identity;
import portus.protocol.tls.KnownServers;
import portus.protocol.tls.TlsClient;
import portus.protocol.FrameTap;
import portus.protocol.Client;
import portus.server.AuthorizedKeys;
import portus.server.Policy;
import portus.server.FileServer;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.file.Path;
import java.util.Map;
import java.util.function.Consumer;

/**
 * The server the workbench starts for itself, serving one folder to the workbench alone
 * on a port of its own.
 *
 * <p>What makes it the workbench's own and nobody else's:
 * <ul>
 * <li>It listens on the loopback address, on a port the system picks. There is no fixed port
 *     for another program to take first, and the workbench connects to the port its own server
 *     was given, never to one it merely expects.</li>
 * <li>Its key and the workbench's are made when it starts and exist only in this process. The
 *     workbench accepts that server key and no other, with nothing to ask the user and nothing
 *     on disk to replace. A program that answers on the port after this server is gone is
 *     refused before a byte of the protocol is sent.</li>
 * <li>The workbench's key is the only one it authorizes, so another user of the machine who
 *     finds the port is turned away in the TLS handshake.</li>
 * </ul>
 */
public final class BundledServer implements AutoCloseable {
    /** The name of the one share it offers. */
    public static final String SHARE = "files";
    private static final String USER = "workbench";
    private static final int TIMEOUT_MS = 8_000;

    private final FileServer server;
    private final Identity client;
    private final KnownServers pin;
    private final int port;

    /** Starts serving {@code folder}. {@code log} is given the server's log lines. */
    public BundledServer(Path folder, Consumer<String> log) throws IOException {
        Identity key = Identity.ephemeral("bundled server");
        client = Identity.ephemeral(USER);
        pin = KnownServers.only(key.fingerprint());
        Policy policy = Policy.builder().share(SHARE, folder, 0).grant(USER, SHARE, true).build();
        server = new FileServer(() -> policy, new InetSocketAddress(InetAddress.getLoopbackAddress(), 0),
                FileServer.Limits.defaults(), log, key, AuthorizedKeys.fixed(Map.of(client.fingerprint(), USER)),
                System::currentTimeMillis, null);
        server.start();
        port = server.port();
    }

    public int port() {
        return port;
    }

    /** The fingerprint of the key the workbench connects with. Not a secret. */
    public String clientFingerprint() {
        return client.fingerprint();
    }

    /** How the workbench's engine reaches this server. */
    public Engine.Link link() {
        String host = InetAddress.getLoopbackAddress().getHostAddress();
        return new Engine.Link() {
            @Override
            public Client connect(FrameTap tap) throws IOException {
                // No first-contact question: a key other than the pinned one is refused outright.
                return TlsClient.connect(host, port, client, pin, null, TIMEOUT_MS, tap);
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
                return "Encrypted with TLS 1.3, within this computer, with keys made when the app started.";
            }
        };
    }

    @Override
    public void close() {
        server.close();
    }
}
