package portus;

import portus.TestRun.Failure;
import portus.TestRun.Skipped;
import portus.cli.ConsolePrompt;
import portus.protocol.tls.Identity;
import portus.protocol.tls.Keygen;
import portus.protocol.tls.KnownServers;
import portus.protocol.tls.Tls;
import portus.protocol.tls.TlsClient;
import portus.protocol.RequestFailedException;
import portus.protocol.Client;
import portus.protocol.ErrorCode;
import portus.server.Server;
import portus.server.ServerKeys;
import portus.server.Throttle;
import portus.server.FileServer;

import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.TrustManager;
import java.io.BufferedReader;
import java.io.ByteArrayOutputStream;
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
import java.nio.file.attribute.PosixFilePermissions;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.List;
import java.util.Random;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;

import static portus.TestRun.check;
import static portus.TestRun.expect;

/**
 * What TLS and the keys are there to guarantee (ADR-0001, ADR-0002; the project brief's list):
 * a changed byte, a replayed connection, a changed server key, and an unauthorized or revoked
 * client key are all rejected, and a peer that hasn't identified itself can cost the server only
 * a bounded amount. Real sockets, the real server, keys made by the real keygen.
 *
 * <p>Where {@code openssl} is installed, some cases are also checked with it: a TLS
 * implementation that shares no code with the JDK's.
 */
public final class TlsTest {
    private static final FileServer.Limits FAST = new FileServer.Limits(
            1_000, 1_000, 5, 1_000, 1, 120_000, 8, 64L * 1024 * 1024, 255, 60 * 60_000L, 1_500, 3, 64, 200, 0);
    private static final String SHARE = "files";

    private Path root;
    private Path served;
    private Path local;
    private Path authorizedKeys;
    private FileServer server;
    private final AtomicLong clock = new AtomicLong(1_000_000_000_000L);
    private final List<String> log = new CopyOnWriteArrayList<>();

    // ------------------------------------------------------------------ what the handshake negotiates

    void negotiatesTls13WithBothKeysAndThePortusProtocol() throws Exception {
        try (SSLSocket socket = TestKeys.handshake(server.port(), TestKeys.ALICE)) {
            expect(socket.getSession().getProtocol(), "TLSv1.3");
            expect(socket.getApplicationProtocol(), "portus");
            check(socket.getSession().getCipherSuite().startsWith("TLS_AES_") || socket.getSession().getCipherSuite().startsWith("TLS_CHACHA20_"),
                    "not a TLS 1.3 cipher suite: " + socket.getSession().getCipherSuite());
            expect(Identity.fingerprint(socket.getSession().getPeerCertificates()[0].getPublicKey()), server.fingerprint());
            expect(socket.getSession().getPeerCertificates()[0].getPublicKey().getAlgorithm(), "EdDSA");
        }
        waitFor(() -> log.stream().anyMatch(l -> l.contains("connected: user alice, key " + TestKeys.ALICE.fingerprint())),
                "the server to name the user and key it accepted");
    }

    void refusesOlderTlsVersions() throws Exception {
        for (String old : List.of("TLSv1.2", "TLSv1.1", "TLSv1")) {
            // With alice's key, so that the version is the only thing the server can object to.
            SSLContext context = oldTlsContextWithAlicesKey();
            try (SSLSocket socket = (SSLSocket) context.getSocketFactory().createSocket(InetAddress.getLoopbackAddress(), server.port())) {
                socket.setSoTimeout(5_000);
                try {
                    socket.setEnabledProtocols(new String[]{old});
                } catch (IllegalArgumentException disabledInThisJdk) {
                    continue; // the JDK itself no longer offers it
                }
                try {
                    socket.startHandshake();
                    throw new Failure("the server completed a " + old + " handshake");
                } catch (IOException refused) {
                    // expected
                }
            }
        }
    }

    /** A context that can speak any TLS version the JDK has, presenting alice's key. */
    private static SSLContext oldTlsContextWithAlicesKey() throws Exception {
        java.security.KeyStore store = java.security.KeyStore.getInstance("PKCS12");
        try (InputStream in = Files.newInputStream(TestKeys.DIRECTORY.resolve("alice.p12"))) {
            store.load(in, TestKeys.PASSPHRASE);
        }
        javax.net.ssl.KeyManagerFactory keys = javax.net.ssl.KeyManagerFactory.getInstance(javax.net.ssl.KeyManagerFactory.getDefaultAlgorithm());
        keys.init(store, TestKeys.PASSPHRASE);
        SSLContext context = SSLContext.getInstance("TLS");
        context.init(keys.getKeyManagers(), new TrustManager[]{TestKeys.ANY_SERVER}, null);
        return context;
    }

    void everyConnectionIsAFullHandshake() throws Exception {
        // One client context for both connections, so the client would resume if it were offered
        // the means. A resumed TLS 1.3 handshake carries no certificates, so the server's side of
        // it is a fraction of the size; here the second must be as large as the first.
        SSLContext context = Tls.context(TestKeys.ALICE, TestKeys.ANY_SERVER);
        try (Proxy proxy = new Proxy(server.port(), null)) {
            long[] sizes = new long[2];
            for (int i = 0; i < 2; i++) {
                long before = proxy.serverToClient().length;
                try (SSLSocket socket = (SSLSocket) context.getSocketFactory().createSocket("127.0.0.1", proxy.port())) {
                    socket.setSSLParameters(Tls.parameters(socket.getSSLParameters()));
                    socket.setSoTimeout(5_000);
                    socket.startHandshake();
                    OutputStream out = socket.getOutputStream();
                    out.write(new byte[]{0x10, 0, 0, 0, 8, 0x50, 0x52, 0x54, 0x53, 0, 1, 0, 1}); // HELLO
                    out.write(new byte[]{0x13, 0, 0, 0, 0});                                      // PING
                    out.flush();
                    expect(socket.getInputStream().readNBytes(19 + 5).length, 24);               // HELLO_OK, PONG
                    Thread.sleep(200); // time for anything the server sends after the handshake
                }
                proxy.awaitQuiet();
                sizes[i] = proxy.serverToClient().length - before;
            }
            check(sizes[0] > 500, "the first handshake was only " + sizes[0] + " bytes from the server");
            check(sizes[1] >= sizes[0] * 9 / 10, "the second connection's handshake was " + sizes[1]
                    + " bytes from the server against " + sizes[0] + " for the first: it was resumed");
        }
        expect((int) log.stream().filter(l -> l.contains("connected: user alice")).count(), 2);
    }

    void refusesAPeerThatDoesNotAskForThePortusProtocol() throws Exception {
        for (String[] alpn : new String[][]{{"http/1.1"}, {"h2", "http/1.1"}, {}}) {
            SSLSocket socket = (SSLSocket) Tls.context(TestKeys.ALICE, TestKeys.ANY_SERVER).getSocketFactory()
                    .createSocket(InetAddress.getLoopbackAddress(), server.port());
            try (socket) {
                SSLParameters parameters = socket.getSSLParameters();
                parameters.setProtocols(new String[]{"TLSv1.3"});
                parameters.setApplicationProtocols(alpn);
                socket.setSSLParameters(parameters);
                socket.setSoTimeout(5_000);
                expectNoService(socket, "ALPN " + Arrays.toString(alpn));
            }
        }
        check(log.stream().noneMatch(l -> l.contains("connected:")), "a connection without the portus ALPN identifier was served");
    }

    // ------------------------------------------------------------------ the wire

    void onlyTlsRecordsCrossTheWire() throws Exception {
        String secretName = "payroll-7f3a9c.txt";
        byte[] content = ("MARKER-" + "d41d8cd98f00b204".repeat(4000)).getBytes(StandardCharsets.UTF_8);
        Files.write(local.resolve("f"), content);
        try (Proxy proxy = new Proxy(server.port(), null)) {
            try (Client c = TestKeys.connect(proxy.port(), TestKeys.ALICE)) {
                c.upload(SHARE, secretName, local.resolve("f"), false, false);
                expect(c.listAll(SHARE).get(0).name(), secretName);
                c.download(SHARE, secretName, local.resolve("back"), false);
            }
            proxy.awaitQuiet();
            for (byte[] stream : List.of(proxy.clientToServer(), proxy.serverToClient())) {
                check(stream.length > content.length, "the proxy saw only " + stream.length + " bytes");
                int applicationRecords = 0;
                for (int at = 0; at < stream.length; ) {
                    check(at + 5 <= stream.length, "bytes on the wire that are not a whole TLS record header");
                    int type = stream[at] & 0xFF;
                    int version = ((stream[at + 1] & 0xFF) << 8) | (stream[at + 2] & 0xFF);
                    int length = ((stream[at + 3] & 0xFF) << 8) | (stream[at + 4] & 0xFF);
                    // 20 change_cipher_spec, 21 alert, 22 handshake, 23 application_data
                    check(type >= 20 && type <= 23, "a record of type " + type + " at offset " + at);
                    check(version == 0x0303 || (at == 0 && version == 0x0301), String.format("record version 0x%04x", version));
                    check(length <= 16384 + 256, "a record of " + length + " bytes");
                    if (at > 0 && type == 22) throw new Failure("a handshake message in the clear after the first flight");
                    if (type == 23) applicationRecords++;
                    at += 5 + length;
                    check(at <= stream.length, "a truncated record");
                }
                check(applicationRecords > 10, "only " + applicationRecords + " encrypted records");
                String latin1 = new String(stream, StandardCharsets.ISO_8859_1);
                check(!latin1.contains(secretName), "the file name is readable on the wire");
                check(!latin1.contains("MARKER-"), "the file content is readable on the wire");
                check(!latin1.contains("PRTS"), "the protocol's magic number is readable on the wire");
                check(!latin1.contains("alice"), "the user name is readable on the wire");
            }
        }
    }

    void aByteChangedOnTheWireIsRejected() throws Exception {
        byte[] data = random(300_000, 4);
        Files.write(local.resolve("up.bin"), data);
        Files.write(served.resolve("down.bin"), data);

        // Upload, with one bit flipped on the way to the server, inside the file data.
        try (Proxy proxy = new Proxy(server.port(), new Flip(true, 150_000))) {
            try (Client c = TestKeys.connect(proxy.port(), TestKeys.ALICE)) {
                c.upload(SHARE, "up.bin", local.resolve("up.bin"), false, false);
                throw new Failure("an upload with a changed byte was accepted");
            } catch (IOException expected) {
                // the server stopped answering
            }
            check(proxy.flipped(), "the proxy never reached the byte it was to change");
        }
        check(!Files.exists(served.resolve("up.bin")), "tampered content was stored");
        waitFor(() -> log.stream().anyMatch(l -> l.contains("closed:") && (l.contains("bad_record_mac") || l.contains("Tag mismatch") || l.contains("MAC"))),
                "the server to log the failed integrity check");

        // Download, with one bit flipped on the way to the client.
        try (Proxy proxy = new Proxy(server.port(), new Flip(false, 150_000))) {
            try (Client c = TestKeys.connect(proxy.port(), TestKeys.ALICE)) {
                c.download(SHARE, "down.bin", local.resolve("down.bin"), false);
                throw new Failure("a download with a changed byte was accepted");
            } catch (IOException expected) {
                // the client's TLS layer refused the record
            }
            check(proxy.flipped(), "the proxy never reached the byte it was to change");
        }
        check(!Files.exists(local.resolve("down.bin")), "tampered content took the file's name");

        // And during the handshake itself: no connection at all.
        for (boolean towardServer : new boolean[]{true, false}) {
            try (Proxy proxy = new Proxy(server.port(), new Flip(towardServer, 60))) {
                try (Client c = TestKeys.connect(proxy.port(), TestKeys.ALICE)) {
                    throw new Failure("a handshake with a changed byte succeeded");
                } catch (IOException expected) {
                    // no connection
                }
            }
        }
    }

    void aReplayedConnectionIsRejected() throws Exception {
        Files.writeString(served.resolve("victim.txt"), "delete me once");
        byte[] recorded;
        try (Proxy proxy = new Proxy(server.port(), null)) {
            try (Client c = TestKeys.connect(proxy.port(), TestKeys.ALICE)) {
                c.delete(SHARE, "victim.txt"); // a real, authorized delete, recorded by an eavesdropper
            }
            proxy.awaitQuiet();
            recorded = proxy.clientToServer();
        }
        check(!Files.exists(served.resolve("victim.txt")), "the original request should have worked");
        Files.writeString(served.resolve("victim.txt"), "restored");
        int connectedBefore = (int) log.stream().filter(l -> l.contains("connected:")).count();

        // The eavesdropper sends alice's exact bytes again, twice.
        for (int i = 0; i < 2; i++) {
            try (Socket replay = new Socket(InetAddress.getLoopbackAddress(), server.port())) {
                replay.setSoTimeout(5_000);
                replay.getOutputStream().write(recorded);
                replay.getOutputStream().flush();
                try {
                    replay.getInputStream().readAllBytes(); // the server's flight, then it closes
                } catch (IOException closed) {
                    // closed
                }
            }
        }
        waitFor(() -> log.stream().filter(l -> l.contains("handshake with") && l.contains("failed")).count() >= 2,
                "the server to reject both replays");
        expect(Files.readString(served.resolve("victim.txt")), "restored");
        expect((int) log.stream().filter(l -> l.contains("connected:")).count(), connectedBefore);
    }

    // ------------------------------------------------------------------ the server's key

    /**
     * Comparing a fingerprint takes longer than the server allows a handshake (1.5 s here, 10 s
     * by default). The question is asked once, and the connection made, rather than refused as
     * "did not accept this key" because the answer took too long.
     */
    void aSlowAnswerToTheFirstContactQuestionStillConnects() throws Exception {
        KnownServers known = new KnownServers(root.resolve("known_servers"));
        List<String> asked = new ArrayList<>();
        try (Client c = TlsClient.connect("127.0.0.1", server.port(), TestKeys.ALICE, known, (host, port, fingerprint) -> {
            asked.add(fingerprint);
            try {
                Thread.sleep(2_500);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
            return true;
        }, 5_000)) {
            c.ping();
        }
        expect(asked, List.of(server.fingerprint()));
        // A key the server doesn't know is still said to be that, after the slow answer.
        Files.delete(known.file());
        try {
            TlsClient.connect("127.0.0.1", server.port(), TestKeys.MALLORY, known, (h, p, f) -> {
                try {
                    Thread.sleep(2_500);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
                return true;
            }, 5_000).close();
            throw new Failure("an unauthorized key connected");
        } catch (TlsClient.KeyNotAcceptedException expected) {
            expect(expected.fingerprint, TestKeys.MALLORY.fingerprint());
        }
    }

    void asksOnFirstContactAndRemembersTheAnswer() throws Exception {
        KnownServers known = new KnownServers(root.resolve("known_servers"));
        List<String> asked = new ArrayList<>();

        // Refused: nothing is remembered, and no request reaches the server.
        try {
            TlsClient.connect("127.0.0.1", server.port(), TestKeys.ALICE, known, (host, port, fingerprint) -> {
                asked.add(host + ":" + port + " " + fingerprint);
                return false;
            }, 5_000).close();
            throw new Failure("connected to a server whose key was refused");
        } catch (TlsClient.ServerNotAcceptedException expected) {
            expect(expected.presented, server.fingerprint());
        }
        expect(asked, List.of("127.0.0.1:" + server.port() + " " + server.fingerprint()));
        check(!Files.exists(known.file()), "a refused key was remembered");
        check(log.stream().noneMatch(l -> l.contains("connected:")), "the server saw a request from a client that refused its key");

        // With nobody to ask (a script), an unknown server is refused too.
        try {
            TlsClient.connect("127.0.0.1", server.port(), TestKeys.ALICE, known, null, 5_000).close();
            throw new Failure("accepted an unknown server with nobody asked");
        } catch (TlsClient.ServerNotAcceptedException expected) {
            // refused
        }

        // Accepted: remembered, and not asked again.
        try (Client c = TlsClient.connect("127.0.0.1", server.port(), TestKeys.ALICE, known, (h, p, f) -> true, 5_000)) {
            c.ping();
        }
        expect(Files.readString(known.file()), "127.0.0.1:" + server.port() + " " + server.fingerprint() + "\n");
        try (Client c = TlsClient.connect("127.0.0.1", server.port(), TestKeys.ALICE, known, (h, p, f) -> {
            throw new Failure("asked again about a server already accepted");
        }, 5_000)) {
            c.ping();
        }
    }

    void thePromptShowsTheFingerprintAndTakesOnlyYes() throws Exception {
        for (String[] answerAndResult : new String[][]{{"yes\n", "true"}, {"no\n", "false"}, {"y\nmaybe\nno\n", "false"},
                {"YES\nyes\n", "true"}, {"", "false"}, {"\n\n", "false"}}) {
            ByteArrayOutputStream shown = new ByteArrayOutputStream();
            ConsolePrompt prompt = new ConsolePrompt(new BufferedReader(new StringReader(answerAndResult[0])),
                    new PrintStream(shown, true, StandardCharsets.UTF_8));
            expect(String.valueOf(prompt.accept("box.local", 3443, "SHA256:abc")), answerAndResult[1]);
            String text = shown.toString(StandardCharsets.UTF_8);
            check(text.contains("SHA256:abc") && text.contains("box.local:3443"), "the prompt doesn't show what is being accepted: " + text);
        }
    }

    void aChangedServerKeyIsRejectedBeforeAnythingIsSent() throws Exception {
        KnownServers known = new KnownServers(root.resolve("known_servers"));
        int port = server.port();
        try (Client c = TlsClient.connect("127.0.0.1", port, TestKeys.ALICE, known, (h, p, f) -> true, 5_000)) {
            c.ping();
        }
        String remembered = Files.readString(known.file());

        // The real server goes away and something else answers on its address, with another key.
        // It authorizes alice, so the only thing that can stop the connection is the client's pin.
        server.close();
        List<String> impostorLog = new CopyOnWriteArrayList<>();
        FileServer impostor = TestKeys.serveToAll(List.of(new FileServer.Share(SHARE, served, true, 0)),
                new InetSocketAddress(InetAddress.getLoopbackAddress(), port), FAST, impostorLog::add,
                TestKeys.IMPOSTOR, authorizedKeys, clock::get);
        for (int attempt = 0; ; attempt++) {
            try {
                impostor.start();
                break;
            } catch (java.net.BindException e) { // the address is free a moment after the old listener closes, not at once
                if (attempt == 40) throw e;
                Thread.sleep(50);
            }
        }
        try {
            try {
                TlsClient.connect("127.0.0.1", port, TestKeys.ALICE, known, (h, p, f) -> {
                    throw new Failure("offered to accept a changed key");
                }, 5_000).close();
                throw new Failure("connected to a server whose key changed");
            } catch (TlsClient.ServerKeyChangedException e) {
                expect(e.expected, TestKeys.SERVER.fingerprint());
                expect(e.presented, TestKeys.IMPOSTOR.fingerprint());
                check(e.getMessage().contains(e.expected) && e.getMessage().contains(e.presented), "the error doesn't show both fingerprints");
                check(e.getMessage().contains(known.file().toString()) && e.getMessage().contains("line 1"), "the error doesn't say what to edit");
            }
            Thread.sleep(300);
            check(impostorLog.stream().noneMatch(l -> l.contains("connected:")), "a request reached the impostor: " + impostorLog);
            expect(Files.readString(known.file()), remembered);
        } finally {
            impostor.close();
        }
    }

    // ------------------------------------------------------------------ the client's key

    void anUnauthorizedKeyIsRefusedAndToldWhy() throws Exception {
        try {
            TestKeys.connect(server.port(), TestKeys.MALLORY).close();
            throw new Failure("a key that isn't on the list was accepted");
        } catch (TlsClient.KeyNotAcceptedException e) {
            expect(e.fingerprint, TestKeys.MALLORY.fingerprint());
            check(e.getMessage().contains("did not accept this key") && e.getMessage().contains(TestKeys.MALLORY.fingerprint()),
                    "the client isn't told what to do: " + e.getMessage());
        }
        waitFor(() -> log.stream().anyMatch(l -> l.contains("handshake") && l.contains(TestKeys.MALLORY.fingerprint()) && l.contains("not authorized")),
                "the server to log which key it refused");
        check(log.stream().noneMatch(l -> l.contains("connected:")), "an unauthorized key was served");

        // No key at all.
        try (SSLSocket socket = (SSLSocket) Tls.context(null, TestKeys.ANY_SERVER).getSocketFactory()
                .createSocket(InetAddress.getLoopbackAddress(), server.port())) {
            socket.setSSLParameters(Tls.parameters(socket.getSSLParameters()));
            socket.setSoTimeout(5_000);
            expectNoService(socket, "no client key");
        }
        check(log.stream().noneMatch(l -> l.contains("connected:")), "a client with no key was served");
    }

    void anIdleConnectionOfARevokedKeyIsClosedWithinASecond() throws Exception {
        try (SSLSocket socket = TestKeys.handshake(server.port(), TestKeys.BOB)) {
            socket.setSoTimeout(3_000);
            OutputStream out = socket.getOutputStream();
            out.write(new byte[]{0x10, 0, 0, 0, 8, 0x50, 0x52, 0x54, 0x53, 0, 1, 0, 1}); // HELLO
            out.flush();
            expect(socket.getInputStream().readNBytes(19).length, 19);                   // HELLO_OK
            Files.writeString(authorizedKeys, TestKeys.ALICE.fingerprint() + " alice\n");
            long start = System.nanoTime();
            // Nothing more is sent: the server acts on the removal, not on a request (section 7).
            byte[] answer = socket.getInputStream().readNBytes(8);
            long tookMs = (System.nanoTime() - start) / 1_000_000;
            check(Arrays.equals(answer, new byte[]{0x12, 0, 0, 0, 3, 0, 8, 1}),
                    "an idle connection of a revoked key was sent " + Arrays.toString(answer) + ", not a fatal ACCESS_REVOKED");
            check(tookMs < 1_000, "the idle connection was closed only after " + tookMs + " ms");
        }
    }

    void aRevokedKeyIsCutOffAndRefused() throws Exception {
        try (Client bob = TestKeys.connect(server.port(), TestKeys.BOB);
             Client alice = TestKeys.connect(server.port(), TestKeys.ALICE)) {
            bob.ping();
            // The administrator removes bob's line.
            Files.writeString(authorizedKeys, TestKeys.ALICE.fingerprint() + " alice\n");
            long start = System.nanoTime();
            IOException failure = null;
            while (failure == null && System.nanoTime() - start < 5_000_000_000L) {
                try {
                    bob.ping();
                    Thread.sleep(50);
                } catch (IOException e) {
                    failure = e;
                }
            }
            long tookMs = (System.nanoTime() - start) / 1_000_000;
            check(failure != null, "a revoked key's open connection kept working");
            check(tookMs < 2_000, "the open connection was closed only after " + tookMs + " ms");
            if (failure instanceof RequestFailedException refused) {
                expect(refused.error, ErrorCode.ACCESS_REVOKED);
                expect(refused.fatal, true);
            }
            alice.ping(); // nobody else is affected
        }
        waitFor(() -> log.stream().anyMatch(l -> l.contains("ERROR ACCESS_REVOKED") && l.contains(TestKeys.BOB.fingerprint())), "the revocation to be logged");
        try {
            TestKeys.connect(server.port(), TestKeys.BOB).close();
            throw new Failure("a revoked key connected again");
        } catch (TlsClient.KeyNotAcceptedException expected) {
            // refused in the handshake
        }
        // And authorizing a key takes effect without a restart.
        Files.writeString(authorizedKeys, TestKeys.ALICE.fingerprint() + " alice\n" + TestKeys.MALLORY.fingerprint() + " mallory\n");
        try (Client mallory = TestKeys.connect(server.port(), TestKeys.MALLORY)) {
            mallory.ping();
        }
    }

    // ------------------------------------------------------------------ before a peer has identified itself

    void throttleBansASourceThatKeepsFailing() {
        AtomicLong now = new AtomicLong(5_000_000);
        Throttle throttle = new Throttle(now::get, 8, 64);
        String source = "203.0.113.7";
        for (int i = 1; i <= 4; i++) {
            expect(throttle.admit(source), Throttle.Admission.ADMITTED);
            throttle.release(source);
            expect(throttle.failed(source), 0L);
            now.addAndGet(1_000);
        }
        expect(throttle.admit(source), Throttle.Admission.ADMITTED); // the 5th attempt is still allowed
        throttle.release(source);
        expect(throttle.failed(source), 60_000L);                    // and its failure starts the ban
        expect(throttle.admit(source), Throttle.Admission.BANNED);   // the 6th is refused without a handshake
        expect(throttle.shouldLogBan(source), true);
        expect(throttle.shouldLogBan(source), false);                // logged once, not per attempt
        expect(throttle.admit("203.0.113.8"), Throttle.Admission.ADMITTED); // another address is unaffected
        now.addAndGet(59_000);
        expect(throttle.admit(source), Throttle.Admission.BANNED);
        now.addAndGet(1_001);
        expect(throttle.admit(source), Throttle.Admission.ADMITTED); // lifted at 60 s
        throttle.release(source);
        for (int i = 0; i < 4; i++) expect(throttle.failed(source), 0L);
        expect(throttle.failed(source), 120_000L);                   // the second ban is twice as long
        now.addAndGet(120_001);
        long ban = 0;
        for (int round = 0; round < 12; round++) {                   // doubling stops at an hour
            for (int i = 0; i < 5; i++) ban = Math.max(ban, throttle.failed(source));
            now.addAndGet(Throttle.LONGEST_BAN_MS + 1);
        }
        expect(ban, Throttle.LONGEST_BAN_MS);
        now.addAndGet(Throttle.FORGET_AFTER_MS + 1);                  // a quiet day starts it over
        for (int i = 0; i < 4; i++) expect(throttle.failed(source), 0L);
        expect(throttle.failed(source), 60_000L);
        // Failures spread out over more than the window never add up to a ban.
        String slow = "203.0.113.9";
        for (int i = 0; i < 20; i++) {
            expect(throttle.failed(slow), 0L);
            now.addAndGet(16_000);
        }
        // An IPv6 source is its /64.
        try {
            expect(Throttle.sourceOf(InetAddress.getByName("2001:db8:1:2:aaaa:bbbb:cccc:dddd")),
                    Throttle.sourceOf(InetAddress.getByName("2001:db8:1:2::1")));
            check(!Throttle.sourceOf(InetAddress.getByName("2001:db8:1:3::1")).equals(Throttle.sourceOf(InetAddress.getByName("2001:db8:1:2::1"))),
                    "different /64s must be different sources");
        } catch (IOException e) {
            throw new Failure(e.toString());
        }
    }

    void bansAnAddressAfterRepeatedFailedHandshakes() throws Exception {
        for (int i = 0; i < Throttle.FAILURES_BEFORE_BAN; i++) {
            try {
                TestKeys.connect(server.port(), TestKeys.MALLORY).close();
                throw new Failure("mallory connected");
            } catch (TlsClient.KeyNotAcceptedException expected) {
                // a failed handshake
            }
        }
        waitFor(() -> log.stream().anyMatch(l -> l.contains("is banned for 60 s")), "the ban to start");
        int handshakes = (int) log.stream().filter(l -> l.contains("handshake with")).count();
        for (int i = 0; i < 3; i++) { // even a good key is refused from a banned address, without a handshake
            try {
                TestKeys.connect(server.port(), TestKeys.ALICE).close();
                throw new Failure("a banned address connected");
            } catch (IOException expected) {
                // closed before the handshake
            }
        }
        expect((int) log.stream().filter(l -> l.contains("handshake with")).count(), handshakes);
        expect((int) log.stream().filter(l -> l.contains("while it is banned")).count(), 1);
        clock.addAndGet(60_001); // the ban runs on the server's clock, which the test owns
        try (Client alice = TestKeys.connect(server.port(), TestKeys.ALICE)) {
            alice.ping();
        }
    }

    /**
     * A connection that isn't TLS is logged with its first bytes and a guess at what sent them.
     * A browser tab sending HTTP gets its own computer banned, and without this only a packet
     * capture would tell why. A real client's handshake gets no such note.
     */
    void aConnectionThatIsNotTlsIsLoggedWithItsFirstBytes() throws Exception {
        try (Socket browser = new Socket(InetAddress.getLoopbackAddress(), server.port())) {
            browser.getOutputStream().write("GET / HTTP/1.1\r\nHost: x\r\n\r\n".getBytes(StandardCharsets.US_ASCII));
            browser.setSoTimeout(5_000);
            try {
                while (browser.getInputStream().read() != -1) {
                    // whatever the server answers before closing
                }
            } catch (IOException closed) {
                // closed
            }
        }
        waitFor(() -> log.stream().anyMatch(l -> l.contains("47 45 54 20 2f 20 48 54") && l.contains("looks like HTTP")),
                "the HTTP request's first bytes in the log: " + log);
        try (Client alice = TestKeys.connect(server.port(), TestKeys.ALICE)) {
            alice.ping();
        }
        try {
            TestKeys.connect(server.port(), TestKeys.MALLORY).close();
            throw new Failure("mallory connected");
        } catch (TlsClient.KeyNotAcceptedException expected) {
            // a TLS handshake that fails on the key
        }
        waitFor(() -> log.stream().filter(l -> l.contains("handshake with")).count() == 2, "mallory's failure in the log");
        check(log.stream().filter(l -> l.contains("first bytes")).count() == 1, "a TLS handshake was described as bytes: " + log);
    }

    void limitsConnectionsThatHaveNotIdentifiedThemselves() throws Exception {
        // FAST allows three unidentified connections per address. Three that say nothing:
        List<Socket> silent = new ArrayList<>();
        try {
            for (int i = 0; i < 3; i++) silent.add(new Socket(InetAddress.getLoopbackAddress(), server.port()));
            waitFor(() -> server.pendingConnections() == 3, "three connections to be pending");
            try (Socket fourth = new Socket(InetAddress.getLoopbackAddress(), server.port())) {
                fourth.setSoTimeout(3_000);
                expect(fourth.getInputStream().read(), -1); // closed at once, no TLS work done for it
            } catch (IOException closedAbruptly) {
                // also closed
            }
            check(log.stream().anyMatch(l -> l.contains("too many connections that have not yet identified themselves")), "no log entry for the refusal");
            // The handshake deadline (1.5 s here) clears them, whatever they do.
            long start = System.nanoTime();
            for (Socket s : silent) {
                s.setSoTimeout(5_000);
                try {
                    expect(s.getInputStream().read(), -1);
                } catch (IOException closedAbruptly) {
                    // closed
                }
            }
            check((System.nanoTime() - start) / 1_000_000 < 4_000, "silent connections were held too long");
            waitFor(() -> server.pendingConnections() == 0, "the pending count to return to zero");
        } finally {
            for (Socket s : silent) s.close();
        }
        clock.addAndGet(Throttle.FAILURE_WINDOW_MS + 1); // those three counted as failed handshakes; let them age out

        // Finishing the handshake is not enough to stop counting: only a HELLO is.
        List<SSLSocket> noHello = new ArrayList<>();
        try {
            for (int i = 0; i < 3; i++) noHello.add(TestKeys.handshake(server.port(), TestKeys.ALICE));
            waitFor(() -> server.pendingConnections() == 3, "three handshaken connections to be pending");
            try {
                TestKeys.connect(server.port(), TestKeys.ALICE).close();
                throw new Failure("a fourth unidentified connection was admitted");
            } catch (IOException expected) {
                // refused
            }
            noHello.get(0).getOutputStream().write(new byte[]{0x10, 0, 0, 0, 8, 0x50, 0x52, 0x54, 0x53, 0, 1, 0, 1}); // HELLO
            noHello.get(0).getOutputStream().flush();
            waitFor(() -> server.pendingConnections() == 2, "the HELLO to free a place");
            try (Client alice = TestKeys.connect(server.port(), TestKeys.ALICE)) {
                alice.ping();
            }
        } finally {
            for (SSLSocket s : noHello) s.close();
        }
    }

    // ------------------------------------------------------------------ keys at rest

    /**
     * Choosing the wrong file as your key is said plainly, before any passphrase is asked for
     * and before its permissions are judged: the server's authorized_keys, a certificate, or
     * anything else that is not a key made by keygen.
     */
    void aFileThatIsNotAKeyIsSaidToBeOneBeforeAnyPassphrase() throws Exception {
        Path listed = Files.writeString(root.resolve("authorized_keys"), "SHA256:" + "A".repeat(43) + " me\n");
        Path renamed = Files.writeString(root.resolve("me.p12"), "SHA256:" + "A".repeat(43) + " me\n");
        Path pem = Files.writeString(root.resolve("server.pem"), "-----BEGIN CERTIFICATE-----\nMIIB\n");
        Path other = Files.write(root.resolve("notes.p12"), new byte[]{1, 2, 3, 4, 5, 6, 7, 8});
        if (posix()) TestKeys.makeReadableByOthers(listed); // what it is comes before how it is kept
        for (Path wrong : List.of(listed, renamed, pem, other)) {
            for (int attempt = 0; attempt < 2; attempt++) {
                try {
                    if (attempt == 0) Identity.requireKeyFile(wrong);
                    else Identity.load(wrong, "anything".toCharArray());
                    throw new Failure(wrong.getFileName() + " was taken for a key");
                } catch (IOException e) {
                    check(e.getMessage().contains("Choose your own key") && !e.getMessage().contains("chmod")
                            && !e.getMessage().contains("passphrase"), "unclear for " + wrong.getFileName() + ": " + e.getMessage());
                }
            }
        }
        check(keyFileRefusal(listed).contains("authorized_keys"), "authorized_keys not named");
        check(keyFileRefusal(pem).contains("PEM"), "a PEM file not named");
        Path key = root.resolve("real.p12");
        Keygen.create(key, "correct horse".toCharArray(), "someone");
        Identity.requireKeyFile(key);
    }

    private static String keyFileRefusal(Path file) {
        try {
            Identity.requireKeyFile(file);
            return "";
        } catch (IOException e) {
            return e.getMessage();
        }
    }

    void keysAreStoredPrivateAndSlowToGuess() throws Exception {
        Path key = root.resolve("new.p12");
        Identity made = Keygen.create(key, "correct horse".toCharArray(), "someone");
        check(made.fingerprint().matches("SHA256:[A-Za-z0-9+/]{43}"), "unexpected fingerprint format: " + made.fingerprint());
        if (posix()) expect(PosixFilePermissions.toString(Files.getPosixFilePermissions(key)), "rw-------");
        try (var left = Files.list(root)) {
            check(left.noneMatch(p -> p.getFileName().toString().startsWith(".keygen-")), "keygen left its scratch directory behind");
        }
        expect(Identity.load(key, "correct horse".toCharArray()).fingerprint(), made.fingerprint());

        try {
            Keygen.create(key, "another one".toCharArray(), "someone");
            throw new Failure("keygen overwrote an existing key");
        } catch (IOException e) {
            check(e.getMessage().contains("never overwritten"), "unexpected: " + e.getMessage());
        }
        try {
            Identity.load(key, "wrong horse".toCharArray());
            throw new Failure("a wrong passphrase opened the key");
        } catch (IOException e) {
            check(e.getMessage().contains("wrong passphrase"), "unexpected: " + e.getMessage());
        }
        if (posix()) {
            for (String loose : List.of("rw-r-----", "rw----r--", "rw-rw----", "rw-r--r--")) {
                Files.setPosixFilePermissions(key, PosixFilePermissions.fromString(loose));
                try {
                    Identity.load(key, "correct horse".toCharArray());
                    throw new Failure("a key file with permissions " + loose + " was used");
                } catch (IOException e) {
                    check(e.getMessage().contains("chmod 600"), "the error doesn't say how to fix it: " + e.getMessage());
                }
            }
            TestKeys.makePrivate(key);
        }
        {
            Path passphrase = Files.writeString(root.resolve("passphrase"), "correct horse\n");
            TestKeys.makeReadableByOthers(passphrase);
            try {
                ServerKeys.passphraseFrom(passphrase);
                throw new Failure("a world-readable passphrase file was used");
            } catch (IOException e) {
                check(TestKeys.saysHowToMakePrivate(e.getMessage()) && e.getMessage().contains("passphrase file"), "unexpected: " + e.getMessage());
            }
            TestKeys.makePrivate(passphrase);
            expect(new String(ServerKeys.passphraseFrom(passphrase)), "correct horse");
        }

        // A second implementation reads what the first wrote: all three work factors are raised.
        String info = openssl(10, "pkcs12", "-in", key.toString(), "-info", "-noout", "-passin", "pass:correct horse");
        if (info == null) throw new Skipped("openssl is not installed, so the keystore's work factor wasn't read back");
        int raised = info.split("Iteration 600000", -1).length - 1;
        check(raised == 3 && !info.contains("Iteration 10000"), "expected 600000 iterations in three places:\n" + info);
    }

    // ------------------------------------------------------------------ another TLS implementation's view

    void opensslSeesTls13OnlyAndNoResumption() throws Exception {
        if (openssl(5, "version") == null) throw new Skipped("openssl is not installed");
        String target = "127.0.0.1:" + server.port();
        Path pem = root.resolve("alice.pem");
        openssl(10, "pkcs12", "-in", TestKeys.DIRECTORY.resolve("alice.p12").toString(), "-nodes", "-out", pem.toString(),
                "-passin", "pass:" + new String(TestKeys.PASSPHRASE));
        check(Files.exists(pem), "openssl could not export the test key");

        for (String old : List.of("-tls1_2", "-tls1_1", "-tls1")) {
            String out = openssl(10, "s_client", "-connect", target, old, "-alpn", "portus", "-cert", pem.toString(), "-key", pem.toString());
            if (out.contains("unknown option") || out.contains("no protocols available")) continue; // this openssl can't offer it
            check(!out.contains("Cipher is TLS_") && !out.matches("(?s).*New, TLSv1\\.[0-2].*"), "openssl completed a handshake with " + old + ":\n" + out);
        }

        String out = openssl(20, "s_client", "-connect", target, "-tls1_3", "-alpn", "portus", "-cert", pem.toString(), "-key", pem.toString(), "-reconnect");
        check(out.contains("New, TLSv1.3"), "openssl could not complete a TLS 1.3 handshake:\n" + out);
        check(out.contains("ALPN protocol: portus"), "ALPN portus was not selected:\n" + out);
        check(!out.contains("Reused, "), "a session was resumed:\n" + out);
        check(out.contains("Peer signature type: Ed25519") || out.contains("ED25519") || out.contains("Ed25519"), "the server key is not Ed25519:\n" + out);

        String wrong = openssl(10, "s_client", "-connect", target, "-tls1_3", "-alpn", "http/1.1", "-cert", pem.toString(), "-key", pem.toString());
        check(!wrong.contains("ALPN protocol: http/1.1"), "the server accepted ALPN http/1.1:\n" + wrong);

        String noKey = openssl(10, "s_client", "-connect", target, "-tls1_3", "-alpn", "portus", "-ign_eof");
        check(noKey.contains("alert number 116"), "a connection with no client key was not refused with certificate_required (116):\n" + noKey);
        waitFor(() -> log.stream().anyMatch(l -> l.contains("connected: user alice")), "openssl's connection as alice to be accepted");
    }

    // ------------------------------------------------------------------ keys that exist only in memory

    /**
     * {@link Identity#ephemeral} writes its certificate by hand, since the JDK cannot make one.
     * Three readers that are not that encoder have to agree with it: the JDK's parser (inside
     * ephemeral itself), a TLS 1.3 handshake in both roles, and openssl.
     */
    void aKeyMadeInMemoryWorksInBothRolesAndOpensslReadsItsCertificate() throws Exception {
        Identity serverKey = Identity.ephemeral("bundled server"), clientKey = Identity.ephemeral("workbench");
        check(!serverKey.fingerprint().equals(clientKey.fingerprint()), "two keys came out the same");
        check(serverKey.fingerprint().matches("SHA256:[A-Za-z0-9+/]{43}"), "not a fingerprint: " + serverKey.fingerprint());
        byte[] certificate;
        List<String> ownLog = new CopyOnWriteArrayList<>();
        try (FileServer own = new FileServer(() -> portus.server.Policy.builder().share(SHARE, served, 0).grant("workbench", SHARE, true).build(),
                new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), FAST, ownLog::add, serverKey,
                portus.server.AuthorizedKeys.fixed(java.util.Map.of(clientKey.fingerprint(), "workbench")), clock::get, null)) {
            own.start();
            try (Client c = TlsClient.connect("127.0.0.1", own.port(), clientKey, KnownServers.only(serverKey.fingerprint()), null, 8_000)) {
                c.ping();
                expect(c.listShares().size(), 1);
            }
            waitFor(() -> ownLog.stream().anyMatch(l -> l.contains("connected: user workbench, key " + clientKey.fingerprint())), "the in-memory client key to be accepted");
            // A key on the fixed list only: alice's is on no list here.
            try {
                TlsClient.connect("127.0.0.1", own.port(), TestKeys.ALICE, KnownServers.only(serverKey.fingerprint()), null, 8_000).close();
                throw new Failure("a key that is not on the fixed list was accepted");
            } catch (TlsClient.KeyNotAcceptedException expected) {
                // refused in the handshake
            }
            // A pin on one key accepts no other, and has nothing to ask.
            try {
                TlsClient.connect("127.0.0.1", own.port(), clientKey, KnownServers.only(TestKeys.SERVER.fingerprint()), (h, p, f) -> true, 8_000).close();
                throw new Failure("a server with another key than the pinned one was accepted");
            } catch (TlsClient.ServerKeyChangedException expected) {
                expect(expected.presented, serverKey.fingerprint());
            }
            try (SSLSocket socket = TestKeys.handshake(own.port(), clientKey)) {
                certificate = socket.getSession().getPeerCertificates()[0].getEncoded();
            }
        }
        if (openssl(5, "version") == null) throw new Skipped("openssl is not installed, so the hand-written certificate was read by the JDK only");
        Path der = Files.write(root.resolve("ephemeral.der"), certificate), pem = root.resolve("ephemeral.pem"), spki = root.resolve("ephemeral.spki");
        String converted = openssl(10, "x509", "-inform", "DER", "-in", der.toString(), "-out", pem.toString());
        check(Files.exists(pem), "openssl could not read the certificate:\n" + converted);
        String text = openssl(10, "x509", "-in", pem.toString(), "-noout", "-text");
        check(text.contains("ED25519") || text.contains("Ed25519"), "openssl does not see an Ed25519 key:\n" + text);
        check(text.contains("bundled server"), "openssl does not see the name:\n" + text);
        // The signature: a self-signed certificate verifies against itself.
        String verified = openssl(10, "verify", "-CAfile", pem.toString(), pem.toString());
        check(verified.contains(": OK"), "openssl does not accept the certificate's signature:\n" + verified);
        // The fingerprint, computed by openssl from the certificate as section 3, item 8 says.
        String pubkey = openssl(10, "x509", "-in", pem.toString(), "-noout", "-pubkey");
        Path pub = Files.writeString(root.resolve("ephemeral.pub"), pubkey.substring(pubkey.indexOf("-----BEGIN")));
        openssl(10, "pkey", "-pubin", "-in", pub.toString(), "-outform", "DER", "-out", spki.toString());
        check(Files.exists(spki), "openssl could not extract the public key");
        String theirs = "SHA256:" + java.util.Base64.getEncoder().withoutPadding().encodeToString(
                java.security.MessageDigest.getInstance("SHA-256").digest(Files.readAllBytes(spki)));
        expect(theirs, serverKey.fingerprint());
    }

    // ------------------------------------------------------------------ the server as it is started

    void theServerProgramServesOverTlsAndRefusesALoosePassphraseFile() throws Exception {
        Path passphrase = Files.writeString(root.resolve("pass"), new String(TestKeys.PASSPHRASE) + "\n");
        TestKeys.makeReadableByOthers(passphrase);
        List<String> command = program(config("127.0.0.1:0", passphrase));
        Process refused = start(command);
        check(refused.waitFor(30, TimeUnit.SECONDS), "the server kept running with a world-readable passphrase file");
        String said = new String(refused.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
        expect(refused.exitValue(), 1);
        check(TestKeys.saysHowToMakePrivate(said) && !said.contains("TLS 1.3 on"), "unexpected output: " + said);

        TestKeys.makePrivate(passphrase);
        Process running = start(command);
        try {
            BufferedReader out = new BufferedReader(new java.io.InputStreamReader(running.getInputStream(), StandardCharsets.UTF_8));
            int port = -1;
            String fingerprint = null;
            for (String line; fingerprint == null && (line = out.readLine()) != null; ) {
                if (line.startsWith("Serving over TLS 1.3")) port = Integer.parseInt(line.substring(line.lastIndexOf(' ') + 1));
                if (line.startsWith("Server key fingerprint: ")) fingerprint = line.substring("Server key fingerprint: ".length());
            }
            expect(fingerprint, TestKeys.SERVER.fingerprint());
            // The pairing code it prints is the address and key a device needs, in one line.
            String pairingLine = out.readLine();
            check(pairingLine != null && pairingLine.startsWith("To add this server on a device, give it: "), "no pairing code: " + pairingLine);
            var pairing = portus.protocol.tls.Pairing.parse(pairingLine.substring(pairingLine.indexOf("portus://")));
            expect(pairing, new portus.protocol.tls.Pairing("127.0.0.1", port, fingerprint));
            // A device given it pins the key before connecting, and so asks nothing.
            KnownServers known = new KnownServers(root.resolve("known"));
            check(known.pin(pairing.host(), pairing.port(), pairing.fingerprint()), "the pairing code was not pinned");
            try (Client c = TlsClient.connect(pairing.host(), pairing.port(), TestKeys.ALICE, known, null, 8_000)) {
                expect(c.listShares().get(0).name(), "files");
            }
        } finally {
            running.destroy();
            running.waitFor(5, TimeUnit.SECONDS);
        }
    }

    /**
     * The program serves the protocol inside TLS and nothing else, on this machine only unless
     * told otherwise. An option it doesn't know is refused, not ignored.
     */
    void theProgramServesOnlyTlsAndOnlyThisMachineUnlessTold() throws Exception {
        Path passphrase = Files.writeString(root.resolve("pass"), new String(TestKeys.PASSPHRASE) + "\n");
        TestKeys.makePrivate(passphrase);
        List<String> program = program(config("127.0.0.1:0", passphrase));
        InetAddress outside = nonLoopbackAddress();

        // As it is started for real: TLS on the loopback address, and only there.
        Process running = start(program);
        try {
            List<String> said = untilFingerprint(running);
            String line = said.stream().filter(l -> l.startsWith("Serving over TLS 1.3 on 127.0.0.1, port ")).findFirst().orElse(null);
            check(line != null, "TLS did not start on the loopback address: " + said);
            int port = Integer.parseInt(line.substring(line.lastIndexOf(' ') + 1));
            new Socket(InetAddress.getLoopbackAddress(), port).close();
            if (outside != null) { // from the network's side: closed
                try (Socket reached = new Socket()) {
                    reached.connect(new InetSocketAddress(outside, port), 2_000);
                    throw new Failure("the server answers on " + outside + " when told to listen on 127.0.0.1");
                } catch (IOException closed) {
                }
            }
        } finally {
            running.destroy();
            running.waitFor(5, TimeUnit.SECONDS);
        }

        // Told to listen on every address: on the network.
        Process open = start(program(config("0.0.0.0:0", passphrase)));
        try {
            List<String> said = untilFingerprint(open);
            check(said.stream().anyMatch(l -> l.startsWith("Serving over TLS 1.3 on all interfaces")), "listen 0.0.0.0 did not open it: " + said);
            // ... and says where, on a machine with a home-network address (none on some test machines).
            boolean homeNetwork = !portus.server.Server.homeNetworkAddresses(1).isEmpty();
            check(said.stream().anyMatch(l -> l.startsWith("Other computers on your network can connect to ")) == homeNetwork,
                    "the network addresses were " + (homeNetwork ? "not " : "") + "said: " + said);
        } finally {
            open.destroy();
            open.waitFor(5, TimeUnit.SECONDS);
        }

        // Anything but the configuration file and its checks: refused, and nothing served.
        for (String stray : List.of("--tls-port=3443", "--lan", "3001")) {
            List<String> asked = new ArrayList<>(program);
            asked.add(asked.indexOf("portus.server.Server") + 1, stray);
            Process refused = start(asked);
            check(refused.waitFor(30, TimeUnit.SECONDS), "the server kept running with " + stray);
            String why = new String(refused.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
            expect(refused.exitValue(), 1);
            check(why.contains("Unable to start the server") && !why.contains("over TLS 1.3 on"),
                    "unexpected output for " + stray + ": " + why);
        }
    }

    /** A configuration for the real program: this test's key, keys, share and audit log. */
    private Path config(String listen, Path passphrase) throws IOException {
        return Files.writeString(served.resolveSibling("portus-" + listen.replaceAll("[^0-9]", "") + ".conf"), String.join("\n",
                "listen " + listen,
                "key " + TestKeys.DIRECTORY.resolve("server.p12"),
                "passphrase-file " + passphrase,
                "authorized-keys " + authorizedKeys,
                "audit-log " + served.resolveSibling("audit.log"),
                "share files " + served,
                "grant * files rw", ""));
    }

    private static List<String> program(Path config) {
        return List.of(Path.of(System.getProperty("java.home"), "bin", "java").toString(), "-cp", System.getProperty("java.class.path"),
                "portus.server.Server", "--config=" + config);
    }

    private static InetAddress nonLoopbackAddress() throws IOException {
        for (java.net.NetworkInterface nic : java.util.Collections.list(java.net.NetworkInterface.getNetworkInterfaces())) {
            if (!nic.isUp() || nic.isLoopback()) continue;
            for (InetAddress address : java.util.Collections.list(nic.getInetAddresses())) {
                if (address instanceof java.net.Inet4Address && !address.isLoopbackAddress()) return address;
            }
        }
        return null;
    }

    /** The lines a started server prints, up to and including its fingerprint. */
    private static List<String> untilFingerprint(Process server) throws IOException {
        BufferedReader out = new BufferedReader(new java.io.InputStreamReader(server.getInputStream(), StandardCharsets.UTF_8));
        List<String> said = new ArrayList<>();
        for (String line; (line = out.readLine()) != null; ) {
            said.add(line);
            if (line.startsWith("Server key fingerprint: ")) break;
        }
        return said;
    }

    // ---------------------------------------------------------------- helpers

    /** Asserts that this TLS connection never gets as far as an answer from the protocol. */
    private static void expectNoService(SSLSocket socket, String what) {
        try {
            socket.startHandshake();
            OutputStream out = socket.getOutputStream();
            out.write(new byte[]{0x10, 0, 0, 0, 8, 0x50, 0x52, 0x54, 0x53, 0, 1, 0, 1}); // HELLO
            out.flush();
            int first = socket.getInputStream().read();
            if (first >= 0) throw new Failure("the server answered a connection with " + what);
        } catch (IOException refused) {
            // refused during or just after the handshake
        }
    }

    /** One bit to change: in which direction, and at which byte of that direction's stream. */
    private record Flip(boolean towardServer, long offset) {
    }

    /** A TCP relay between a client and the server that records everything and can change one bit. */
    private static final class Proxy implements AutoCloseable {
        private final ServerSocket listener = new ServerSocket(0, 5, InetAddress.getLoopbackAddress());
        private final ByteArrayOutputStream toServer = new ByteArrayOutputStream();
        private final ByteArrayOutputStream toClient = new ByteArrayOutputStream();
        private final AtomicInteger pumps = new AtomicInteger();
        private final List<Socket> sockets = new CopyOnWriteArrayList<>();
        private volatile boolean flipped;

        Proxy(int serverPort, Flip flip) throws IOException {
            Thread.ofVirtual().start(() -> {
                while (!listener.isClosed()) {
                    try {
                        Socket client = listener.accept();
                        Socket upstream = new Socket(InetAddress.getLoopbackAddress(), serverPort);
                        sockets.add(client);
                        sockets.add(upstream);
                        pump(client, upstream, toServer, flip != null && flip.towardServer() ? flip.offset() : -1);
                        pump(upstream, client, toClient, flip != null && !flip.towardServer() ? flip.offset() : -1);
                    } catch (IOException e) {
                        return;
                    }
                }
            });
        }

        private void pump(Socket from, Socket to, ByteArrayOutputStream record, long flipAt) {
            pumps.incrementAndGet();
            Thread.ofVirtual().start(() -> {
                long position = 0;
                byte[] buffer = new byte[16_384];
                try {
                    InputStream in = from.getInputStream();
                    OutputStream out = to.getOutputStream();
                    for (int n; (n = in.read(buffer)) >= 0; ) {
                        if (flipAt >= position && flipAt < position + n) {
                            buffer[(int) (flipAt - position)] ^= 0x01;
                            flipped = true;
                        }
                        synchronized (record) {
                            record.write(buffer, 0, n);
                        }
                        out.write(buffer, 0, n);
                        out.flush();
                        position += n;
                    }
                    to.shutdownOutput();
                } catch (IOException e) {
                    try {
                        to.close();
                        from.close();
                    } catch (IOException ignored) {
                    }
                } finally {
                    pumps.decrementAndGet();
                }
            });
        }

        int port() {
            return listener.getLocalPort();
        }

        boolean flipped() {
            return flipped;
        }

        /** Waits until both directions of every relayed connection have ended. */
        void awaitQuiet() throws Exception {
            waitFor(() -> pumps.get() == 0, "the relayed connection to finish");
        }

        byte[] clientToServer() {
            synchronized (toServer) {
                return toServer.toByteArray();
            }
        }

        byte[] serverToClient() {
            synchronized (toClient) {
                return toClient.toByteArray();
            }
        }

        @Override
        public void close() throws IOException {
            listener.close();
            for (Socket s : sockets) s.close();
        }
    }

    /** openssl's combined output, or null if it isn't installed. Its standard input is empty. */
    private static String openssl(int seconds, String... arguments) throws Exception {
        List<String> command = new ArrayList<>();
        command.add("openssl");
        command.addAll(List.of(arguments));
        Process process;
        try {
            process = new ProcessBuilder(command).redirectErrorStream(true).redirectInput(ProcessBuilder.Redirect.from(TestKeys.nullDevice())).start();
        } catch (IOException notInstalled) {
            return null;
        }
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        Thread reader = Thread.ofVirtual().start(() -> {
            try {
                process.getInputStream().transferTo(out);
            } catch (IOException ignored) {
            }
        });
        if (!process.waitFor(seconds, TimeUnit.SECONDS)) process.destroyForcibly();
        reader.join(2_000);
        return out.toString(StandardCharsets.UTF_8);
    }

    private static Process start(List<String> command) throws IOException {
        ProcessBuilder builder = new ProcessBuilder(command).redirectErrorStream(true);
        builder.environment().remove("JAVA_TOOL_OPTIONS");
        return builder.start();
    }

    private boolean posix() {
        return Files.getFileAttributeView(root, java.nio.file.attribute.PosixFileAttributeView.class) != null;
    }

    private static byte[] random(int size, long seed) {
        byte[] data = new byte[size];
        new Random(seed).nextBytes(data);
        return data;
    }

    private interface Condition {
        boolean holds() throws Exception;
    }

    private static List<String> LAST_LOG;

    private static void waitFor(Condition condition, String what) throws Exception {
        long end = System.nanoTime() + 8_000_000_000L;
        while (System.nanoTime() < end) {
            if (condition.holds()) return;
            Thread.sleep(20);
        }
        throw new Failure("timed out waiting for " + what + (LAST_LOG == null ? "" : "; server log: " + LAST_LOG));
    }

    private void setUp() throws IOException {
        root = Files.createTempDirectory("portus-tls-test");
        served = Files.createDirectory(root.resolve("served"));
        local = Files.createDirectory(root.resolve("local"));
        authorizedKeys = TestKeys.authorizeAliceAndBob(root.resolve("authorized_keys"));
        server = TestKeys.serveToAll(List.of(new FileServer.Share(SHARE, served, true, 0)),
                new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), FAST, log::add,
                TestKeys.SERVER, authorizedKeys, clock::get);
        server.start();
        LAST_LOG = log;
    }

    private void tearDown() throws IOException {
        server.close();
        try (var paths = Files.walk(root)) {
            paths.sorted(Comparator.reverseOrder()).forEach(p -> p.toFile().delete());
        }
    }

    public static void main(String[] args) throws Exception {
        TestRun.run(TlsTest.class, args);
    }
}
