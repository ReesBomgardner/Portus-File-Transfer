package portus;

import portus.protocol.tls.Identity;
import portus.protocol.tls.Keygen;
import portus.protocol.Messages;
import portus.protocol.Client;
import portus.server.Server;
import portus.workbench.model.SharingSettings;
import portus.workbench.model.SharingSettings.Access;
import portus.workbench.protocol.SharingServer;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Set;

import static portus.TestRun.check;
import static portus.TestRun.expect;

/**
 * This Computer, shared from the app: the files the app writes, the server it runs
 * from them, and what turning sharing off, removing a device and quitting do. Each test that
 * serves uses its own folder and a port no other program holds.
 */
public final class SharingTest {
    private final Path root;
    private int made;

    private SharingTest() throws IOException {
        root = Files.createTempDirectory("portus-sharing");
    }

    // ------------------------------------------------------------------ the files

    void theFilesTheAppWritesPassTheServersOwnCheck() throws Exception {
        SharingSettings settings = fresh(true);
        Path photos = Files.createDirectories(root.resolve("Photos " + made));
        String name = settings.addFolder(photos);
        settings.addDevice(TestKeys.ALICE.fingerprint() + " alice");
        settings.setAccess(TestKeys.ALICE.fingerprint(), name, Access.READ);
        List<String> out = new ArrayList<>();
        List<String> problems = Server.check(settings.config(), TestKeys.PASSPHRASE, out::add);
        check(problems.isEmpty(), "portus-server --check-config would refuse what the app wrote:\n" + String.join("\n", out));
        String config = Files.readString(settings.config());
        check(config.contains("listen 0.0.0.0:"), "home network is not listening on every address:\n" + config);
        check(!config.contains("passphrase-file"), "a passphrase file was named:\n" + config);
        check(config.contains("grant alice files rw") && config.contains("grant alice " + name + " ro"), config);
        String keys = Files.readString(settings.authorizedKeys());
        check(!keys.contains(SharingSettings.APP_USER), "the app's own key was written to authorized_keys:\n" + keys);
    }

    void whatIsWrittenIsWhatIsReadBack() throws Exception {
        SharingSettings settings = fresh(false);
        settings.addDevice(TestKeys.ALICE.fingerprint() + " alice");
        settings.addDevice(TestKeys.BOB.fingerprint());
        settings.renameDevice(TestKeys.BOB.fingerprint(), "bobs-laptop");
        Path moved = Files.createDirectories(root.resolve("moved-" + made));
        settings.setFirstFolder(moved);
        SharingSettings again = SharingSettings.load(settings.folder(), moved);
        expect(again.homeNetwork(), false);
        expect(again.port(), settings.port());
        expect(again.devices(), settings.devices());
        expect(again.folders(), settings.folders());
        expect(again.devices().get(1).name(), "bobs-laptop");
    }

    void aChangeTheServerWouldRefuseIsNotWritten() throws Exception {
        SharingSettings settings = fresh(true);
        String before = Files.readString(settings.config());
        Path inside = Files.createDirectories(settings.folders().get(0).path().resolve("inside"));
        try {
            settings.addFolder(inside);
            throw new AssertionError("a folder inside the shared one was accepted");
        } catch (IllegalArgumentException expected) {
            check(expected.getMessage().contains("overlap"), expected.getMessage());
        }
        expect(Files.readString(settings.config()), before);
        expect(settings.folders().size(), 1);
    }

    void removingAFolderRemovesItsGrants() throws Exception {
        SharingSettings settings = fresh(true);
        String name = settings.addFolder(Files.createDirectories(root.resolve("music-" + made)));
        settings.addDevice(TestKeys.ALICE.fingerprint() + " alice");
        settings.setAccess(TestKeys.ALICE.fingerprint(), name, Access.WRITE);
        settings.removeFolder(name);
        String config = Files.readString(settings.config());
        check(!config.contains(name), config);
        try {
            settings.removeFolder(SharingSettings.FIRST_FOLDER);
            throw new AssertionError("This Computer's own folder was unshared");
        } catch (IllegalArgumentException expected) {
            // always shared
        }
    }

    /** A name that reaches a Swing label as "<html>…" is drawn as markup. A device name can't be one. */
    void aDeviceNameCanNotBeMarkup() throws Exception {
        SharingSettings settings = fresh(true);
        SharingSettings.Device added = settings.addDevice(TestKeys.ALICE.fingerprint() + " <html><img src=http://x/>");
        expect(added.name(), "device");
        check(settings.whyNotADeviceName("<html><b>x", added.fingerprint()) != null, "markup accepted as a device name");
        check(settings.whyNotADeviceName(SharingSettings.APP_USER, added.fingerprint()) != null, "the app's own name accepted");
        try {
            settings.addDevice("ssh-ed25519 AAAA… not a Portus line");
            throw new AssertionError("a line with no fingerprint was accepted");
        } catch (IllegalArgumentException expected) {
            check(expected.getMessage().contains("SHA256:"), expected.getMessage());
        }
    }

    // ------------------------------------------------------------------ the server

    void theAppSeesEveryFolderAndADeviceOnlyWhatItIsGranted() throws Exception {
        SharingSettings settings = fresh(false);
        String other = settings.addFolder(Files.createDirectories(root.resolve("other-" + made)));
        settings.addDevice(TestKeys.ALICE.fingerprint() + " alice");
        try (SharingServer server = SharingServer.start(settings, TestKeys.SERVER, line -> { })) {
            try (Client app = server.link().connect(portus.protocol.FrameTap.NONE)) {
                expect(names(app.listShares()), List.of(SharingSettings.FIRST_FOLDER, other));
            }
            try (Client alice = TestKeys.connect(server.port(), TestKeys.ALICE)) {
                expect(names(alice.listShares()), List.of(SharingSettings.FIRST_FOLDER));
                expect(server.devicesConnected(), Set.of("alice"));
                long before = server.changesMade();
                Path note = Files.writeString(root.resolve("note-" + made + ".txt"), "from alice\n");
                alice.upload(SharingSettings.FIRST_FOLDER, "note.txt", note, false, false);
                check(server.changesMade() > before, "an upload by a device did not count as a change, so the app would not show it");
                settings.setAccess(TestKeys.ALICE.fingerprint(), other, Access.READ);
                server.reload();
                expect(names(alice.listShares()), List.of(SharingSettings.FIRST_FOLDER, other));
            }
            try (Client bob = TestKeys.connect(server.port(), TestKeys.BOB)) {
                bob.ping();
                throw new AssertionError("a key that was never added connected");
            } catch (IOException expected) {
                // refused in the handshake
            }
        }
    }

    void turningSharingOffClosesEveryConnectionAndTheListener() throws Exception {
        SharingSettings settings = fresh(false);
        settings.addDevice(TestKeys.ALICE.fingerprint() + " alice");
        SharingServer server = SharingServer.start(settings, TestKeys.SERVER, line -> { });
        int port = server.port();
        Client alice = TestKeys.connect(port, TestKeys.ALICE);
        alice.ping();
        server.close();
        check(server.isClosed(), "not closed");
        try {
            alice.ping();
            throw new AssertionError("a device's connection survived sharing being turned off");
        } catch (IOException expected) {
            // closed by the server
        } finally {
            alice.close();
        }
        try (Socket socket = new Socket()) {
            socket.connect(new InetSocketAddress(InetAddress.getLoopbackAddress(), port), 2_000);
            throw new AssertionError("something still listens on port " + port + " after sharing was turned off");
        } catch (IOException expected) {
            // nothing listens
        }
        String audit = Files.readString(settings.auditLog(), StandardCharsets.UTF_8);
        check(audit.contains("SERVER_START") && audit.contains("SERVER_STOP"), "start and stop are not on record:\n" + audit);
    }

    void aRemovedDeviceIsCutOffWithinASecond() throws Exception {
        SharingSettings settings = fresh(false);
        settings.addDevice(TestKeys.ALICE.fingerprint() + " alice");
        try (SharingServer server = SharingServer.start(settings, TestKeys.SERVER, line -> { });
             Client alice = TestKeys.connect(server.port(), TestKeys.ALICE)) {
            alice.ping();
            long removed = System.nanoTime();
            settings.removeDevice(TestKeys.ALICE.fingerprint());
            long cutMs = -1;
            while ((System.nanoTime() - removed) / 1_000_000 < 3_000) {
                try {
                    alice.ping();
                } catch (IOException cut) {
                    cutMs = (System.nanoTime() - removed) / 1_000_000;
                    break;
                }
                Thread.sleep(20);
            }
            check(cutMs >= 0, "the removed device was still connected after 3 s");
            check(cutMs <= 1_000, "the removed device was cut off after " + cutMs + " ms, not within a second");
            // The connection's own thread ends a moment after the socket is closed.
            long end = System.nanoTime() + 1_000_000_000L;
            while (!server.devicesConnected().isEmpty() && System.nanoTime() < end) Thread.sleep(10);
            expect(server.devicesConnected(), Set.of());
        }
    }

    void aPortInUseIsSaidWithTheNextFreeOne() throws Exception {
        SharingSettings settings = fresh(false);
        try (ServerSocket holder = new ServerSocket()) {
            holder.bind(new InetSocketAddress(InetAddress.getLoopbackAddress(), settings.port()));
            try (SharingServer ignored = SharingServer.start(settings, TestKeys.SERVER, line -> { })) {
                throw new AssertionError("started on a port another program holds");
            } catch (SharingServer.PortTaken taken) {
                expect(taken.port, settings.port());
                check(taken.free > taken.port, "no free port offered: " + taken.free);
            }
        }
        // Nothing was left open: the same settings start once the port is free.
        try (SharingServer server = SharingServer.start(settings, TestKeys.SERVER, line -> { })) {
            expect(server.port(), settings.port());
        }
    }

    void aKeyMadeInTheAppIsAKeyTheServerAccepts() throws Exception {
        Path file = root.resolve("device-" + (++made) + ".p12");
        Identity key = Keygen.create(file, "app passphrase".toCharArray(), "my-laptop");
        SharingSettings settings = fresh(false);
        settings.addDevice(Keygen.authorizedKeysLine(key, "my-laptop"));
        expect(settings.devices().get(0).name(), "my-laptop");
        try (SharingServer server = SharingServer.start(settings, TestKeys.SERVER, line -> { });
             Client client = TestKeys.connect(server.port(), Identity.load(file, "app passphrase".toCharArray()))) {
            client.ping();
        }
    }

    /**
     * A server key replaced in Settings: a device that saved the old key is refused, with
     * nothing sent, until it forgets that key; then it is asked about the new one as the first
     * time. Other servers' saved keys are kept.
     */
    void aReplacedServerKeyIsRefusedUntilTheDeviceForgetsTheOldOne() throws Exception {
        SharingSettings settings = fresh(false);
        settings.addDevice(TestKeys.ALICE.fingerprint() + " alice");
        Path knownFile = root.resolve("known-" + made);
        Files.writeString(knownFile, "other.example:3443 SHA256:Zx0tq6l2Q2kGv7cP0n8Yp1wR5mJ3hX9bT4sD6fA2eKc\n");
        portus.protocol.tls.KnownServers known = new portus.protocol.tls.KnownServers(knownFile);
        String host = InetAddress.getLoopbackAddress().getHostAddress();
        try (SharingServer server = SharingServer.start(settings, TestKeys.SERVER, line -> { });
             Client alice = portus.protocol.tls.TlsClient.connect(host, server.port(), TestKeys.ALICE, known, (h, p, f) -> true, 8_000)) {
            alice.ping();
        }

        Identity replaced = SharingServer.replaceServerKey(settings, "new server passphrase".toCharArray());
        check(!replaced.fingerprint().equals(TestKeys.SERVER.fingerprint()), "the new key is the old one");
        expect(Identity.load(settings.serverKey(), "new server passphrase".toCharArray()).fingerprint(), replaced.fingerprint());
        check(!Files.exists(settings.serverKey().resolveSibling(".server.p12.new")), "a half-made key was left behind");

        try (SharingServer server = SharingServer.start(settings, replaced, line -> { })) {
            try (Client refused = portus.protocol.tls.TlsClient.connect(host, server.port(), TestKeys.ALICE, known, (h, p, f) -> true, 8_000)) {
                throw new AssertionError("a device that saved the old key connected without a word");
            } catch (portus.protocol.tls.TlsClient.ServerKeyChangedException expected) {
                expect(expected.presented, replaced.fingerprint());
            }
            known.forget(host, server.port());
            boolean[] asked = {false};
            try (Client again = portus.protocol.tls.TlsClient.connect(host, server.port(), TestKeys.ALICE, known, (h, p, f) -> {
                asked[0] = f.equals(replaced.fingerprint());
                return true;
            }, 8_000)) {
                again.ping();
            }
            check(asked[0], "the device was not asked about the new key");
            expect(known.fingerprintOf(host, server.port()), replaced.fingerprint());
            expect(known.fingerprintOf("other.example", 3443), "SHA256:Zx0tq6l2Q2kGv7cP0n8Yp1wR5mJ3hX9bT4sD6fA2eKc");
        }
    }

    // ------------------------------------------------------------------ helpers

    /** New settings in their own folder, written, on a port nothing listens on now. */
    private SharingSettings fresh(boolean homeNetwork) throws IOException {
        made++;
        Path first = Files.createDirectories(root.resolve("files-" + made));
        SharingSettings settings = SharingSettings.load(root.resolve("sharing-" + made), first);
        int port;
        try (ServerSocket probe = new ServerSocket(0, 1, InetAddress.getLoopbackAddress())) {
            port = probe.getLocalPort();
        }
        settings.setReach(homeNetwork, port);
        Files.copy(TestKeys.DIRECTORY.resolve("server.p12"), settings.serverKey());
        return settings;
    }

    private static List<String> names(List<Messages.ShareEntry> shares) {
        return shares.stream().map(Messages.ShareEntry::name).toList();
    }

    private void tearDown() throws IOException {
        try (var paths = Files.walk(root)) {
            paths.sorted(Comparator.reverseOrder()).forEach(p -> p.toFile().delete());
        }
    }

    public static void main(String[] args) throws Exception {
        TestRun.run(SharingTest.class, args);
    }
}
