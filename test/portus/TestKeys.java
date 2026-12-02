package portus;

import portus.protocol.tls.Identity;
import portus.protocol.tls.Keygen;
import portus.protocol.tls.KnownServers;
import portus.protocol.tls.Tls;
import portus.protocol.tls.TlsClient;
import portus.protocol.Client;

import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.X509ExtendedTrustManager;
import java.io.IOException;
import java.net.InetAddress;
import java.net.Socket;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.security.cert.X509Certificate;

/**
 * Keys for the tests, made once per run by the real {@link Keygen} (so every test run also
 * exercises key generation): a server, two authorized clients, a client nobody authorized, and
 * a second server to stand in for an impostor.
 */
final class TestKeys {

    /** A server that grants each share to every authorized key, writable as the share says. */
    static portus.server.FileServer serveToAll(List<portus.server.FileServer.Share> shares, java.net.InetSocketAddress bind,
                                               portus.server.FileServer.Limits limits, java.util.function.Consumer<String> log,
                                               Identity identity, Path authorized, java.util.function.LongSupplier clockMillis) {
        portus.server.Policy.Builder builder = portus.server.Policy.builder();
        for (var share : shares) {
            builder.share(share.name(), share.root(), share.capacity()).grant(portus.server.Policy.EVERYONE, share.name(), share.writable());
            if (share.hardLinks()) builder.allowHardLinks(share.name());
        }
        portus.server.Policy policy = builder.build();
        return new portus.server.FileServer(() -> policy, bind, limits, log, identity, authorized, clockMillis, null);
    }
    static final char[] PASSPHRASE = "test passphrase".toCharArray();
    static final Path DIRECTORY;
    static final Identity SERVER, ALICE, BOB, MALLORY, IMPOSTOR;

    static {
        Tls.initialize();
        try {
            DIRECTORY = Files.createTempDirectory("portus-test-keys");
            SERVER = Keygen.create(DIRECTORY.resolve("server.p12"), PASSPHRASE, "server");
            ALICE = Keygen.create(DIRECTORY.resolve("alice.p12"), PASSPHRASE, "alice");
            BOB = Keygen.create(DIRECTORY.resolve("bob.p12"), PASSPHRASE, "bob");
            MALLORY = Keygen.create(DIRECTORY.resolve("mallory.p12"), PASSPHRASE, "mallory");
            IMPOSTOR = Keygen.create(DIRECTORY.resolve("impostor.p12"), PASSPHRASE, "server");
            Runtime.getRuntime().addShutdownHook(new Thread(() -> {
                try (var paths = Files.walk(DIRECTORY)) {
                    paths.sorted(java.util.Comparator.reverseOrder()).forEach(p -> p.toFile().delete());
                } catch (IOException ignored) {
                }
            }));
        } catch (IOException e) {
            throw new ExceptionInInitializerError(e);
        }
    }

    private TestKeys() {
    }

    /** Writes an authorized-keys file naming alice and bob. */
    /** Only the owner may read or change it: mode 600, or on Windows an access list with the owner alone. */
    static Path makePrivate(Path file) throws IOException {
        portus.protocol.tls.Identity.makePrivate(file);
        return file;
    }

    /** Others may read it: mode 644, or on Windows an access list that also lets the Users group read. */
    static void makeReadableByOthers(Path file) throws IOException {
        var posix = Files.getFileAttributeView(file, java.nio.file.attribute.PosixFileAttributeView.class);
        if (posix != null) {
            posix.setPermissions(java.nio.file.attribute.PosixFilePermissions.fromString("rw-r--r--"));
            return;
        }
        var acl = Files.getFileAttributeView(file, java.nio.file.attribute.AclFileAttributeView.class);
        if (acl == null) throw new IOException("this file system has no permissions to loosen");
        var users = file.getFileSystem().getUserPrincipalLookupService().lookupPrincipalByGroupName("Users");
        var entries = new java.util.ArrayList<>(acl.getAcl());
        entries.add(java.nio.file.attribute.AclEntry.newBuilder().setType(java.nio.file.attribute.AclEntryType.ALLOW)
                .setPrincipal(users).setPermissions(java.nio.file.attribute.AclEntryPermission.READ_DATA).build());
        acl.setAcl(entries);
    }

    /** What a refusal of a loose private file tells the user to run: chmod, or icacls on Windows. */
    static boolean saysHowToMakePrivate(String message) {
        return message.contains("chmod 600") || message.contains("icacls");
    }

    /** The Python the reference server and the tools run under: -Dportus.python, python3 by default ("python" on Windows). */
    static String python() {
        String configured = System.getProperty("portus.python");
        if (configured != null && !configured.isBlank()) return configured;
        return System.getProperty("os.name", "").startsWith("Windows") ? "python" : "python3";
    }

    /** A file that is always empty to read: /dev/null, or NUL on Windows. */
    static java.io.File nullDevice() {
        return new java.io.File(System.getProperty("os.name", "").startsWith("Windows") ? "NUL" : "/dev/null");
    }

    static Path authorizeAliceAndBob(Path file) throws IOException {
        Files.writeString(file, "# test keys\n" + ALICE.fingerprint() + " alice\n" + BOB.fingerprint() + " bob\n");
        return file;
    }

    /**
     * The arguments that start the real server program ({@code portus.server.Server}) on
     * {@code port}, serving one share, "files", in {@code dir}: a configuration file naming its
     * key, a passphrase file only its owner can read, an authorized-keys file and an audit log,
     * all in {@code dir}. Skips nothing: on a file system without POSIX permissions the program refuses
     * the passphrase file, and the caller sees that.
     */
    static List<String> serverProgram(Path dir, int port) throws IOException {
        Path passphrase = Files.writeString(dir.resolve("passphrase"), new String(PASSPHRASE) + "\n");
        makePrivate(passphrase);
        Path files = Files.createDirectories(dir.resolve("files"));
        Path config = Files.writeString(dir.resolve("portus.conf"), String.join("\n",
                "listen 127.0.0.1:" + port,
                "key " + DIRECTORY.resolve("server.p12"),
                "passphrase-file " + passphrase,
                "authorized-keys " + authorizeAliceAndBob(dir.resolve("authorized_keys")),
                "audit-log " + dir.resolve("audit.log"),
                "share files " + files,
                "grant * files rw", ""));
        return List.of("--config=" + config);
    }

    /** A client connection as {@code identity} that accepts whatever key the server shows. */
    static Client connect(int port, Identity identity) throws IOException {
        KnownServers known = new KnownServers(Files.createTempFile(DIRECTORY, "known", ".txt"));
        return TlsClient.connect("127.0.0.1", port, identity, known, (host, p, fingerprint) -> true, 8_000);
    }

    /** A TLS connection with the handshake done and nothing sent, for tests that write frames by hand. */
    static SSLSocket handshake(int port, Identity identity) throws IOException {
        SSLSocket socket = (SSLSocket) Tls.context(identity, ANY_SERVER).getSocketFactory()
                .createSocket(InetAddress.getLoopbackAddress(), port);
        socket.setSSLParameters(Tls.parameters(socket.getSSLParameters()));
        socket.setSoTimeout(8_000);
        socket.startHandshake();
        return socket;
    }

    /** For tests only: accepts any server key. */
    static final X509ExtendedTrustManager ANY_SERVER = new X509ExtendedTrustManager() {
        public void checkClientTrusted(X509Certificate[] c, String a, Socket s) { }
        public void checkServerTrusted(X509Certificate[] c, String a, Socket s) { }
        public void checkClientTrusted(X509Certificate[] c, String a, SSLEngine e) { }
        public void checkServerTrusted(X509Certificate[] c, String a, SSLEngine e) { }
        public void checkClientTrusted(X509Certificate[] c, String a) { }
        public void checkServerTrusted(X509Certificate[] c, String a) { }
        public X509Certificate[] getAcceptedIssuers() { return new X509Certificate[0]; }
    };

    /**
     * Stops a process and every process it started, and waits for them. On Windows, python.exe
     * in WindowsApps is a launcher that starts the real Python as a child: stopping only the
     * launcher leaves the server running, holding its files open.
     */
    static void stopProcessTree(Process process) {
        java.util.List<ProcessHandle> children = process.descendants().toList();
        process.destroyForcibly();
        for (ProcessHandle child : children) child.destroyForcibly();
        try {
            process.waitFor(10, java.util.concurrent.TimeUnit.SECONDS);
            for (ProcessHandle child : children) child.onExit().get(10, java.util.concurrent.TimeUnit.SECONDS);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        } catch (java.util.concurrent.ExecutionException | java.util.concurrent.TimeoutException ignored) {
            // gone or going: the caller's own retries cover the rest
        }
    }
}
