package portus;

import portus.protocol.tls.KnownServers;
import portus.protocol.tls.TlsClient;
import portus.protocol.FrameTap;
import portus.protocol.Messages;
import portus.protocol.Client;
import portus.server.FileServer;

import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Comparator;
import java.util.List;

/**
 * Run by the packaging scripts with a packaged runtime, not the JDK: proves that the runtime jlink
 * made holds everything the programs need. A missing module shows up here, not on a user's machine.
 *
 * <ul>
 * <li>{@code tools}: the command-line runtime. It makes keys with its own keytool, serves over
 *     TLS 1.3 with Ed25519 keys, and a client uploads, lists and downloads.</li>
 * <li>{@code workbench}: the app's runtime. It starts the bundled server and lists its share
 *     over TLS, as the window does at start, and makes a key with its own keytool and shares
 *     with it, as Settings ▸ Sharing does.</li>
 * </ul>
 * Prints "package check: ok" and exits 0, or names what failed and exits 1.
 */
public final class PackageSmoke {

    public static void main(String[] args) throws Exception {
        if (args.length != 1 || !List.of("tools", "workbench").contains(args[0])) {
            System.out.println("usage: PackageSmoke tools|workbench");
            System.exit(2);
        }
        Path dir = Files.createTempDirectory("portus-package-check");
        try {
            System.out.println("runtime: " + System.getProperty("java.home"));
            if (args[0].equals("tools")) tools(dir);
            else workbench(dir);
            System.out.println("package check (" + args[0] + "): ok");
        } catch (Throwable e) {
            System.out.println("package check (" + args[0] + "): FAILED: " + e);
            e.printStackTrace(System.out);
            System.exit(1);
        } finally {
            try (var paths = Files.walk(dir)) {
                paths.sorted(Comparator.reverseOrder()).forEach(p -> p.toFile().delete());
            }
        }
        System.exit(0);
    }

    private static void tools(Path dir) throws Exception {
        // TestKeys makes its keys with Keygen, which runs this runtime's own keytool.
        Path files = Files.createDirectories(dir.resolve("files"));
        FileServer server = TestKeys.serveToAll(List.of(new FileServer.Share("files", files, true, 0)),
                new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), FileServer.Limits.defaults(), line -> { },
                TestKeys.SERVER, TestKeys.authorizeAliceAndBob(dir.resolve("authorized_keys")), System::currentTimeMillis);
        server.start();
        try {
            KnownServers known = new KnownServers(dir.resolve("known_servers"));
            Path local = Files.writeString(dir.resolve("hello.txt"), "hello from a packaged runtime");
            try (Client c = TlsClient.connect("127.0.0.1", server.port(), TestKeys.ALICE, known, (h, p, f) -> true, 8_000)) {
                c.upload("files", "hello.txt", local, false, false);
                List<String> names = c.listAll("files").stream().map(Messages.FileEntry::name).toList();
                if (!names.equals(List.of("hello.txt"))) throw new IllegalStateException("listed " + names);
                c.download("files", "hello.txt", dir.resolve("back.txt"), false);
            }
            if (!Files.readString(dir.resolve("back.txt")).equals("hello from a packaged runtime")) {
                throw new IllegalStateException("the file came back different");
            }
            System.out.println("  keys, TLS 1.3, upload, list, download: ok");
        } finally {
            server.close();
        }
    }

    private static void workbench(Path dir) throws Exception {
        System.setProperty("java.awt.headless", "true");
        Path served = Files.createDirectories(dir.resolve("server_files"));
        try (var bundled = new portus.workbench.protocol.BundledServer(served, line -> { })) {
            try (Client c = bundled.link().connect(FrameTap.NONE)) {
                String share = c.listShares().get(0).name();
                c.listAll(share);
            }
        }
        // Sharing: a server key made with this runtime's keytool, the app's sharing
        // server started from the files the app writes, and the app's own connection to it.
        portus.workbench.model.SharingSettings settings = portus.workbench.model.SharingSettings.load(dir.resolve("sharing"), served);
        settings.setReach(false, freePort());
        portus.protocol.tls.Identity key = portus.protocol.tls.Keygen.create(settings.serverKey(), "package check".toCharArray(), "server");
        try (var sharing = portus.workbench.protocol.SharingServer.start(settings, key, line -> { });
             Client c = sharing.link().connect(FrameTap.NONE)) {
            c.listAll(c.listShares().get(0).name());
        }
        // The look and feel and the window code load: nothing is shown.
        Class.forName("com.formdev.flatlaf.themes.FlatMacDarkLaf");
        Class.forName("portus.workbench.WorkbenchApp");
        java.util.prefs.Preferences.userRoot();
        System.out.println("  bundled server over TLS 1.3, a key from keytool, sharing, FlatLaf, preferences: ok");
    }

    private static int freePort() throws java.io.IOException {
        try (var probe = new java.net.ServerSocket(0, 1, InetAddress.getLoopbackAddress())) {
            return probe.getLocalPort();
        }
    }
}
