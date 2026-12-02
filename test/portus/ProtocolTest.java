package portus;

import portus.TestRun.Failure;
import portus.TestRun.Skipped;
import portus.protocol.FrameTap;
import portus.protocol.FrameType;
import portus.protocol.Frames;
import portus.protocol.Messages;
import portus.protocol.Messages.*;
import portus.protocol.RequestFailedException;
import portus.protocol.Client;
import portus.protocol.ErrorCode;
import portus.server.FileServer;

import java.io.ByteArrayOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.BasicFileAttributes;
import java.nio.file.LinkOption;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.FileTime;
import java.security.MessageDigest;
import java.text.Normalizer;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.HexFormat;
import java.util.List;
import java.util.Random;
import java.util.concurrent.CopyOnWriteArrayList;

import static portus.TestRun.check;
import static portus.TestRun.expect;

/**
 * The protocol against docs/protocol.md: the codec against the document's own byte examples,
 * and a real server on a loopback port driven both by {@link Client} and by hand-built bytes.
 * Every connection to that server is TLS 1.3 with a client key, as in use; there is no other way
 * to reach it. What TLS and the keys themselves guarantee is tested in {@code TlsTest}.
 * Run by {@code make test}; exits non-zero if anything fails. Which test covers which
 * requirement of the specification is listed in docs/conformance.md.
 */
public final class ProtocolTest {
    private static final FileServer.Limits FAST = new FileServer.Limits(
            600, 600, 2, 600, 1, 120_000, 8, 64L * 1024 * 1024, 255, 60 * 60_000L, 2_000, 32, 64, 200, 0);
    private static final String SHARE = "files";

    private Path root;
    private Path served;
    private Path readOnly;
    private Path local;
    private FileServer server;
    private final List<String> log = new CopyOnWriteArrayList<>();

    // ------------------------------------------------------------------ the document's examples

    void specExamplesMatchByteForByte() throws Exception {
        byte[] hello6 = "hello\n".getBytes(StandardCharsets.UTF_8);
        byte[] digest = MessageDigest.getInstance("SHA-256").digest(hello6);
        long t = 1762819200000L; // 2025-11-11T00:00:00Z
        List<byte[]> built = List.of(
                Frames.encode(FrameType.HELLO, new Hello(1, 1).encode()),
                Frames.encode(FrameType.HELLO_OK, new HelloOk(1, 255, 300, 1L << 30).encode()),
                Frames.encode(FrameType.LIST, new ListRequest("files", "", 0).encode()),
                Frames.encode(FrameType.LIST_PAGE, new ListPage(false, List.of(
                        new FileEntry("Shows", true, 0, t + 120_000),
                        new FileEntry("a.txt", 6, t),
                        new FileEntry("r\u00e9sum\u00e9.pdf", 5L << 30, t + 60_000))).encode()),
                Frames.encode(FrameType.LIST, new ListRequest("files", "Shows", "", 0).encode()),
                Frames.encode(FrameType.MKDIR, new Messages.Mkdir("files", "Shows/Firefly (2002)").encode()),
                Frames.encode(FrameType.OK, new byte[0]),
                Frames.encode(FrameType.RENAME, new Rename("files", "a.txt", "Shows/a.txt", 0).encode()),
                Frames.encode(FrameType.OK, new byte[0]),
                Frames.encode(FrameType.DELETE, new Delete("files", "Shows", 0).encode()),
                Frames.encode(FrameType.ERROR, new ErrorMessage(ErrorCode.FOLDER_NOT_EMPTY.code, false).encode()),
                Frames.encode(FrameType.DELETE, new Delete("files", "Shows", Messages.FLAG_RECURSIVE).encode()),
                Frames.encode(FrameType.OK, new byte[0]),
                Frames.encode(FrameType.RENAME, new Rename("files", "Shows", "Shows/Old", 0).encode()),
                Frames.encode(FrameType.ERROR, new ErrorMessage(ErrorCode.INVALID_MOVE.code, false).encode()),
                Frames.encode(FrameType.UPLOAD, new Upload("files", "a.txt", 6, Messages.FLAG_RESUME).encode()),
                Frames.encode(FrameType.UPLOAD_OK, new UploadOk(0).encode()),
                Frames.encode(FrameType.DATA, hello6),
                Frames.encode(FrameType.END, new End(digest).encode()),
                Frames.encode(FrameType.OK, new byte[0]),
                Frames.encode(FrameType.DOWNLOAD, new Download("files", "a.txt", 4).encode()),
                Frames.encode(FrameType.DOWNLOAD_OK, new DownloadOk(6, t).encode()),
                Frames.encode(FrameType.DATA, "o\n".getBytes(StandardCharsets.UTF_8)),
                Frames.encode(FrameType.END, new End(digest).encode()),
                Frames.encode(FrameType.RENAME, new Rename("files", "a.txt", "b.txt", Messages.FLAG_OVERWRITE).encode()),
                Frames.encode(FrameType.ERROR, new ErrorMessage(ErrorCode.NOT_FOUND.code, false).encode()));
        List<byte[]> documented = framesInSection12();
        expect(documented.size(), built.size());
        for (int i = 0; i < built.size(); i++) {
            expect(hex(built.get(i)), hex(documented.get(i)));
            // And the other direction: each documented frame parses, and encodes back to itself.
            byte[] frame = documented.get(i);
            Frames.Header header = Frames.parseHeader(Arrays.copyOf(frame, 5));
            byte[] payload = Arrays.copyOfRange(frame, 5, frame.length);
            expect(header.length(), payload.length);
            expect(hex(reencode(header.type(), payload)), hex(payload));
        }
    }

    /** The hex of every "C" and "S" line in the code blocks of section 11, continuation lines included. */
    private static List<byte[]> framesInSection12() throws IOException {
        String doc = Files.readString(Path.of("docs/protocol.md"));
        String section = doc.substring(doc.indexOf("## 11. Examples"), doc.indexOf("## 12."));
        List<byte[]> frames = new ArrayList<>();
        StringBuilder current = null;
        boolean inBlock = false;
        for (String line : section.lines().toList()) {
            if (line.startsWith("```")) {
                inBlock = !inBlock;
                if (!inBlock && current != null) {
                    frames.add(HexFormat.of().parseHex(current.toString()));
                    current = null;
                }
                continue;
            }
            if (!inBlock) continue;
            if (line.startsWith("C ") || line.startsWith("S ")) {
                if (current != null) frames.add(HexFormat.of().parseHex(current.toString()));
                current = new StringBuilder(line.substring(2).replace(" ", ""));
            } else if (current != null) {
                current.append(line.replace(" ", ""));
            }
        }
        return frames;
    }

    private static byte[] reencode(FrameType type, byte[] payload) throws IOException {
        return switch (type) {
            case HELLO -> Hello.parse(payload).encode();
            case HELLO_OK -> HelloOk.parse(payload).encode();
            case ERROR -> ErrorMessage.parse(payload).encode();
            case PING, PONG, OK, LIST_SHARES -> {
                Messages.requireEmpty(type, payload);
                yield payload;
            }
            case SHARES -> Shares.parse(payload).encode();
            case LIST -> ListRequest.parse(payload).encode();
            case LIST_PAGE -> ListPage.parse(payload).encode();
            case DELETE -> Delete.parse(payload).encode();
            case RENAME -> Rename.parse(payload).encode();
            case MKDIR -> Messages.Mkdir.parse(payload).encode();
            case DOWNLOAD -> Download.parse(payload).encode();
            case DOWNLOAD_OK -> DownloadOk.parse(payload).encode();
            case UPLOAD -> Upload.parse(payload).encode();
            case UPLOAD_OK -> UploadOk.parse(payload).encode();
            case DATA -> {
                Messages.requireDataLength(payload.length);
                yield payload;
            }
            case END -> End.parse(payload).encode();
        };
    }

    /**
     * The fuzz target's property, on 200,000 inputs made by mutating the document's examples:
     * every input gets a verdict and nothing is thrown. A stand-in for a coverage-guided run
     * ({@code make fuzz}), not a replacement for one.
     */
    void parserGivesAVerdictOnEveryInput() throws Exception {
        List<byte[]> seeds = framesInSection12();
        Random random = new Random(20261111);
        for (int i = 0; i < 200_000; i++) {
            byte[] seed = seeds.get(random.nextInt(seeds.size()));
            byte[] input = new byte[1 + seed.length + random.nextInt(4)];
            input[0] = (byte) random.nextInt(4);
            System.arraycopy(seed, 0, input, 1, Math.min(seed.length, input.length - 1));
            for (int flips = random.nextInt(4); flips > 0; flips--) {
                input[random.nextInt(input.length)] = (byte) random.nextInt(256);
            }
            if (random.nextInt(4) == 0) input = Arrays.copyOf(input, random.nextInt(input.length + 1));
            try {
                FrameParserFuzzer.fuzzerTestOneInput(input);
            } catch (Throwable t) {
                throw new Failure("the parser threw " + t + " on " + hex(input));
            }
        }
    }

    // ------------------------------------------------------------------ handshake (6.1)

    void handshakeAnnouncesTheServersLimits() throws Exception {
        try (Wire w = new Wire()) {
            w.send(FrameType.HELLO, new Hello(1, 1).encode());
            HelloOk ok = HelloOk.parse(w.read(FrameType.HELLO_OK));
            expect(ok, new HelloOk(1, 255, 2, 64L * 1024 * 1024));
        }
        try (Wire w = new Wire()) { // a range that includes 1, with bytes after max_version
            w.sendRaw(h("10 0000000c 50525453 0001 0009 deadbeef"));
            expect(HelloOk.parse(w.read(FrameType.HELLO_OK)).version(), 1);
        }
    }

    void answersNothingToAPeerThatIsNotPortus() throws Exception {
        for (String first : List.of(
                "01 05 61 2e 74 78 74",                     // a frame type no client sends first
                "10 00000008 50525458 0001 0001",            // magic "PRTX"
                "10 00000004 50525453",                      // HELLO too short to hold a version range
                "10 00010001 50525453 0001 0001",            // HELLO longer than any frame may be
                "16 0301 0200 0100 01fc 0303",               // the start of a TLS ClientHello
                "47 4554 202f 2048 5454 502f 312e 31")) {    // "GET / HTTP/1.1"
            try (Wire w = new Wire()) {
                w.sendRaw(h(first));
                w.expectClosedWithNothingSent();
            }
        }
        try (Wire w = new Wire()) { // says nothing at all: closed after the HELLO timeout, silently
            w.expectClosedWithNothingSent();
        }
    }

    void refusesAVersionItDoesNotSpeak() throws Exception {
        try (Wire w = new Wire()) {
            w.send(FrameType.HELLO, new Hello(3, 9).encode());
            expect(hex(w.readFrameBytes()), "12 00 00 00 03 00 04 01");
            w.expectClosed();
        }
        try (Wire w = new Wire()) {
            w.send(FrameType.HELLO, new Hello(5, 2).encode()); // min above max
            w.expectError(ErrorCode.MALFORMED_FRAME, true);
            w.expectClosed();
        }
    }

    void refusesConnectionsBeyondTheLimit() throws Exception {
        List<Client> held = new ArrayList<>();
        try {
            for (int i = 0; i < FAST.maxConnections(); i++) held.add(client());
            try (Wire w = new Wire()) {
                w.send(FrameType.HELLO, new Hello(1, 1).encode());
                w.expectError(ErrorCode.TOO_MANY_CONNECTIONS, true);
                w.expectClosed();
            }
            held.remove(0).close();
            waitFor(() -> {
                try (Client again = client()) {
                    return true;
                } catch (IOException e) {
                    return false;
                }
            }, "a connection slot to free up");
        } finally {
            held.forEach(Client::close);
        }
    }

    // ------------------------------------------------------------------ framing (4, 6.3)

    void refusesFramesThatBreakTheFraming() throws Exception {
        try (Wire w = new Wire().hello()) { // 65,537-byte DATA: refused from the header alone
            w.sendRaw(h("34 00010001"));
            expect(hex(w.readFrameBytes()), "12 00 00 00 03 00 02 01");
            w.expectClosed();
        }
        try (Wire w = new Wire().hello()) { // PING with a payload
            w.sendRaw(h("13 00000001 00"));
            expect(hex(w.readFrameBytes()), "12 00 00 00 03 00 01 01");
            w.expectClosed();
        }
        for (String unexpected : List.of(
                "7f 00000000",                 // a type this version doesn't define
                "11 00000000",                 // HELLO_OK: only a server sends it
                "10 00000008 50525453 0001 0001", // a second HELLO
                "34 00000001 00",              // DATA with no upload in progress
                "35 00000020 " + "00".repeat(32))) {
            try (Wire w = new Wire().hello()) {
                w.sendRaw(h(unexpected));
                w.expectError(ErrorCode.UNEXPECTED_FRAME, true);
                w.expectClosed();
            }
        }
        // An oversized length is reported before an unknown type: the order of section 4, rule 5.
        try (Wire w = new Wire().hello()) {
            w.sendRaw(h("7f 00010001"));
            w.expectError(ErrorCode.FRAME_TOO_LARGE, true);
        }
    }

    void refusesMalformedPayloads() throws Exception {
        String files = "0005 66696c6573 ";
        List<Frame> malformed = List.of(
                new Frame(FrameType.DELETE, h(files + "0002 c0af")),              // name is an overlong "/"
                new Frame(FrameType.DELETE, h(files + "0003 eda080")),            // name is a lone surrogate
                new Frame(FrameType.DELETE, h(files + "0000")),                   // empty file name
                new Frame(FrameType.DELETE, h(files + "0005 61")),                // name longer than the payload
                new Frame(FrameType.DELETE, h(files + "0001 61 000000")),         // bytes after the last field
                new Frame(FrameType.UPLOAD, h(files + "0005 612e747874 0000000000000006 04")), // undefined flag bit
                new Frame(FrameType.UPLOAD, h(files + "0005 612e747874 8000000000000000 00")), // size above 2^63-1
                new Frame(FrameType.RENAME, h(files + "0005 612e747874 0005 622e747874 02")),  // RESUME on RENAME
                new Frame(FrameType.LIST, h(files + "0000 00")),                  // LIST missing half its limit
                new Frame(FrameType.DOWNLOAD, h(files + "0001 61 00000000000000")), // offset one byte short
                new Frame(FrameType.LIST_SHARES, h("00")));                       // a payload where none belongs
        for (Frame frame : malformed) {
            try (Wire w = new Wire().hello()) {
                w.send(frame.type, frame.payload);
                w.expectError(ErrorCode.MALFORMED_FRAME, true);
                w.expectClosed();
            }
        }
        try (Wire w = new Wire().hello()) { // a name field of 1,025 bytes: over the wire limit
            ByteArrayOutputStream p = new ByteArrayOutputStream();
            p.writeBytes(h("0005 66696c6573 0401"));
            p.writeBytes(new byte[1025]);
            w.send(FrameType.DELETE, p.toByteArray());
            w.expectError(ErrorCode.MALFORMED_FRAME, true);
        }
    }

    void handlesARequestDeliveredOneByteAtATime() throws Exception {
        Files.writeString(served.resolve("a.txt"), "x");
        try (Wire w = new Wire().hello()) {
            for (byte b : Frames.encode(FrameType.LIST, new ListRequest(SHARE, "", 0).encode())) {
                w.sendRaw(new byte[]{b});
                Thread.sleep(2);
            }
            expect(ListPage.parse(w.read(FrameType.LIST_PAGE)).files().get(0).name(), "a.txt");
        }
    }

    // ------------------------------------------------------------------ names (5.1)

    void refusesInvalidNamesWithoutClosing() throws Exception {
        Files.writeString(local.resolve("f"), "x");
        try (Client c = client()) {
            // Paths (5.2): an empty part, a part that is "." or "..", or 33 parts, as well as any
            // part that breaks a name rule (5.1). "a/b" itself is a valid path now.
            for (String name : List.of("a//b", "/a", "a/", "a/../b", "a/./b", "ok/.hidden", "ok/a\u202eb",
                    "a/".repeat(32) + "a", "a\\b", ".hidden", "..", "a\nb", "a\u0000b", "a\u007fb", "a\u009bb",
                    "a\u2028b", "a\u2029b", "a\u202efdp.exe", "a\u2066b", "a\u200bb", "a\u2060b", "\ufeffa",
                    "x".repeat(256))) {
                expectRefused(ErrorCode.INVALID_NAME, () -> c.upload(SHARE, name, local.resolve("f"), false, false));
                expectRefused(ErrorCode.INVALID_NAME, () -> c.delete(SHARE, name));
                expectRefused(ErrorCode.INVALID_NAME, () -> c.rename(SHARE, "f", name, false));
                expectRefused(ErrorCode.INVALID_NAME, () -> c.download(SHARE, name, local.resolve("out"), false));
            }
            c.ping(); // the same connection is still good
            c.upload(SHARE, "x".repeat(255), local.resolve("f"), false, false); // exactly at the limit
            c.upload(SHARE, "name.part", local.resolve("f"), false, false);    // ".part" is an ordinary name
            c.upload(SHARE, "\ud83d\udc68\u200d\ud83d\udcbb.txt", local.resolve("f"), false, false); // ZWJ is allowed
        }
        try (var files = Files.list(served)) {
            expect(files.filter(Files::isRegularFile).count(), 3L);
        }
    }

    /**
     * Specification 5.1, rule 8: a server whose files are on Windows refuses names Windows can't
     * hold as one ordinary file, with the reason, and keeps the connection. Forced on here with
     * {@code portus.windowsNames}; on Windows it is on by itself. Elsewhere such names are
     * ordinary.
     */
    void aServerUnderWindowsRulesRefusesNamesWindowsCanNotHold() throws Exception {
        Files.writeString(local.resolve("f"), "x");
        String before = System.getProperty("portus.windowsNames");
        System.setProperty("portus.windowsNames", "true");
        try (Client c = client()) {
            for (String name : List.of("a:b", "NUL", "nul.txt", "COM1", "a.", "a ", "a?b", "ok/NUL", "a./b")) {
                expectRefused(ErrorCode.INVALID_NAME, () -> c.upload(SHARE, name, local.resolve("f"), false, false));
                expectRefused(ErrorCode.INVALID_NAME, () -> c.rename(SHARE, "f", name, false));
                expectRefused(ErrorCode.INVALID_NAME, () -> c.download(SHARE, name, local.resolve("out"), false));
            }
            c.ping();
            c.upload(SHARE, "console.txt", local.resolve("f"), false, false); // only looks like a device
        } finally {
            if (before == null) System.clearProperty("portus.windowsNames");
            else System.setProperty("portus.windowsNames", before);
        }
        check(log.stream().anyMatch(l -> l.contains("a Windows file name can't contain")), "the reason was not logged: " + log);
        if (!System.getProperty("os.name", "").startsWith("Windows")) {
            try (Client c = client()) {
                c.upload(SHARE, "a:b", local.resolve("f"), false, false); // an ordinary name on this system
            }
        }
    }

    void normalizesNamesToNfc() throws Exception {
        String nfd = Normalizer.normalize("\u00e9.txt", Normalizer.Form.NFD);
        String nfc = "\u00e9.txt";
        check(!nfd.equals(nfc), "the test needs two different forms");
        Files.writeString(local.resolve("f"), "hello");
        try (Client c = client()) {
            c.upload(SHARE, nfd, local.resolve("f"), false, false);
            expect(c.listAll(SHARE).stream().map(FileEntry::name).toList(), List.of(nfc));
            expect(hex(Files.list(served).filter(Files::isRegularFile).findFirst().orElseThrow()
                    .getFileName().toString().getBytes(StandardCharsets.UTF_8)), "c3 a9 2e 74 78 74");
            c.download(SHARE, nfd, local.resolve("back"), false); // asked for in NFD, found as NFC
            expect(Files.readString(local.resolve("back")), "hello");
            expectRefused(ErrorCode.ALREADY_EXISTS, () -> c.upload(SHARE, nfd, local.resolve("f"), false, false));
        }
    }

    void logsEveryNameItHides() throws Exception {
        server.close();
        String nfd = Normalizer.normalize("caf\u00e9.txt", Normalizer.Form.NFD);
        Files.writeString(served.resolve(nfd), "x");
        boolean control = true; // Windows can't hold a control character in a name, so only the NFD name is tried there
        try {
            Files.writeString(served.resolve("bad\u001b[2Jname"), "x");
        } catch (java.nio.file.InvalidPathException e) {
            if (!WINDOWS) throw e;
            control = false;
        }
        Files.writeString(served.resolve(".dotfile"), "x");
        Files.writeString(served.resolve("fine.txt"), "x");
        log.clear();
        startServer(FAST);
        try (Client c = client()) {
            expect(c.listAll(SHARE).stream().map(FileEntry::name).toList(), List.of("fine.txt"));
            c.listAll(SHARE);
        }
        List<String> hidden = log.stream().filter(l -> l.contains("hidden in share")).toList();
        expect(hidden.size(), control ? 2 : 1); // once each, at start; not again on each listing; not the dot-file
        check(hidden.stream().anyMatch(l -> l.contains("Normalization Form C")), "no entry for the NFD name: " + hidden);
        if (control) check(hidden.stream().anyMatch(l -> l.contains("\\u001b") && l.contains("control character")), "no entry for the control character: " + hidden);
        for (String line : log) check(line.chars().noneMatch(Character::isISOControl), "raw control character in the log");
    }

    // ------------------------------------------------------------------ transfers (7.5, 7.6)

    void uploadThenDownloadRoundTripsBytesExactly() throws Exception {
        byte[] data = random(3 * 1024 * 1024 + 517, 42);
        Files.write(local.resolve("data.bin"), data);
        try (Client c = client()) {
            expect(c.upload(SHARE, "data.bin", local.resolve("data.bin"), false, false), 0L);
            expect(sha(served.resolve("data.bin")), sha(local.resolve("data.bin")));
            FileEntry listed = c.listAll(SHARE).get(0);
            expect(listed.size(), (long) data.length);
            expect(listed.modifiedMillis(), Files.getLastModifiedTime(served.resolve("data.bin")).toMillis());
            Client.Downloaded got = c.download(SHARE, "data.bin", local.resolve("copy.bin"), false);
            expect(got.size(), (long) data.length);
            expect(sha(local.resolve("copy.bin")), sha(local.resolve("data.bin")));
            Files.write(local.resolve("empty"), new byte[0]);
            c.upload(SHARE, "empty", local.resolve("empty"), false, false);
            c.download(SHARE, "empty", local.resolve("empty.back"), false);
            expect(Files.size(local.resolve("empty.back")), 0L);
        }
        try (var staged = Files.list(served.resolve(".portus-staging"))) {
            expect(staged.count(), 0L);
        }
    }

    void downloadAnnouncesSizeAndSendsADigestOfTheWholeFile() throws Exception {
        byte[] data = random(200_000, 7);
        Files.write(served.resolve("f.bin"), data);
        byte[] whole = MessageDigest.getInstance("SHA-256").digest(data);
        for (long offset : new long[]{0, 1, 65_536, 199_999, 200_000}) {
            try (Wire w = new Wire().hello()) {
                w.send(FrameType.DOWNLOAD, new Download(SHARE, "f.bin", offset).encode());
                expect(DownloadOk.parse(w.read(FrameType.DOWNLOAD_OK)).size(), 200_000L);
                ByteArrayOutputStream got = new ByteArrayOutputStream();
                while (true) {
                    Frame f = w.readFrame();
                    if (f.type == FrameType.END) {
                        expect(hex(End.parse(f.payload).sha256()), hex(whole));
                        break;
                    }
                    expect(f.type, FrameType.DATA);
                    check(f.payload.length >= 1 && f.payload.length <= 65_536, "DATA of " + f.payload.length);
                    got.writeBytes(f.payload);
                }
                expect(hex(sha(got.toByteArray())), hex(sha(Arrays.copyOfRange(data, (int) offset, data.length))));
                w.send(FrameType.PING, new byte[0]); // and the connection is back in READY
                w.read(FrameType.PONG);
            }
        }
        try (Client c = client()) {
            expectRefused(ErrorCode.INVALID_OFFSET, () -> rawDownload(c, "f.bin", 200_001));
            expectRefused(ErrorCode.NOT_FOUND, () -> c.download(SHARE, "absent", local.resolve("x"), false));
            c.ping();
        }
    }

    /**
     * A download into a folder that can't be written fails before DOWNLOAD is sent, so the
     * connection stays in step and nothing is left behind; a refused one leaves no empty file.
     */
    void aDownloadThatCanNotBeWrittenLocallyIsNotRequested() throws Exception {
        Files.write(served.resolve("f.bin"), new byte[100_000]);
        int before = log.size();
        try (Client c = client()) {
            try {
                c.download(SHARE, "f.bin", local.resolve("missing").resolve("f.bin"), false);
                throw new Failure("a download into a missing folder succeeded");
            } catch (RequestFailedException e) {
                throw new Failure("the request was sent: " + e);
            } catch (IOException expected) {
                // the local file could not be opened
            }
            c.ping(); // still in step: nothing was sent, so nothing has to be drained
            expectRefused(ErrorCode.NOT_FOUND, () -> c.download(SHARE, "absent", local.resolve("absent"), false));
            c.ping();
        }
        check(since(before).stream().noneMatch(l -> l.contains("DOWNLOAD") && l.contains("f.bin")),
                "the server was asked for f.bin: " + since(before));
        try (var left = Files.list(local)) {
            expect(left.map(p -> p.getFileName().toString()).filter(n -> n.contains("absent")).toList(), List.of());
        }
    }

    /** The server's log lines from {@code from} on, copied: the server may still be adding to it. */
    private List<String> since(int from) {
        List<String> all = List.copyOf(log);
        return all.subList(Math.min(from, all.size()), all.size());
    }

    private void rawDownload(Client unused, String name, long offset) throws IOException {
        try (Wire w = new Wire().hello()) {
            w.send(FrameType.DOWNLOAD, new Download(SHARE, name, offset).encode());
            Frame f = w.readFrame();
            if (f.type == FrameType.ERROR) {
                ErrorMessage e = ErrorMessage.parse(f.payload);
                throw new RequestFailedException(e.code(), e.fatal());
            }
        }
    }

    void resumesAnInterruptedUpload() throws Exception {
        byte[] data = random(300_000, 9);
        Files.write(local.resolve("big.bin"), data);
        try (Wire w = new Wire().hello()) { // 150,000 bytes arrive, then the connection dies
            w.send(FrameType.UPLOAD, new Upload(SHARE, "big.bin", data.length, Messages.FLAG_RESUME).encode());
            expect(UploadOk.parse(w.read(FrameType.UPLOAD_OK)).offset(), 0L);
            w.send(FrameType.DATA, Arrays.copyOfRange(data, 0, 65_536));
            w.send(FrameType.DATA, Arrays.copyOfRange(data, 65_536, 131_072));
            w.send(FrameType.DATA, Arrays.copyOfRange(data, 131_072, 150_000));
        }
        waitFor(() -> log.stream().anyMatch(l -> l.contains("kept for resume")), "the server to notice the lost connection");
        check(!Files.exists(served.resolve("big.bin")), "an unfinished upload must not appear under its name");
        try (Client c = client()) {
            expect(c.listAll(SHARE).size(), 0);
            expect(c.upload(SHARE, "big.bin", local.resolve("big.bin"), false, true), 150_000L);
            expect(sha(served.resolve("big.bin")), sha(local.resolve("big.bin")));
        }
    }

    void startsOverWhenResumeIsNotAskedFor() throws Exception {
        byte[] data = random(100_000, 3);
        Files.write(local.resolve("f.bin"), data);
        try (Wire w = new Wire().hello()) {
            w.send(FrameType.UPLOAD, new Upload(SHARE, "f.bin", data.length, Messages.FLAG_RESUME).encode());
            w.read(FrameType.UPLOAD_OK);
            w.send(FrameType.DATA, Arrays.copyOfRange(data, 0, 50_000));
        }
        waitFor(() -> log.stream().anyMatch(l -> l.contains("kept for resume")), "the partial upload to be kept");
        try (Client c = client()) {
            expect(c.upload(SHARE, "f.bin", local.resolve("f.bin"), false, false), 0L);
            expect(sha(served.resolve("f.bin")), sha(local.resolve("f.bin")));
        }
    }

    void aResumedUploadOfAChangedFileIsRefusedAndDiscarded() throws Exception {
        byte[] first = random(100_000, 1);
        byte[] changed = random(100_000, 2); // same name and size, different content
        try (Wire w = new Wire().hello()) {
            w.send(FrameType.UPLOAD, new Upload(SHARE, "f.bin", first.length, Messages.FLAG_RESUME).encode());
            w.read(FrameType.UPLOAD_OK);
            w.send(FrameType.DATA, Arrays.copyOfRange(first, 0, 60_000));
        }
        waitFor(() -> log.stream().anyMatch(l -> l.contains("kept for resume")), "the partial upload to be kept");
        Files.write(local.resolve("f.bin"), changed);
        try (Client c = client()) {
            expectRefused(ErrorCode.HASH_MISMATCH, () -> c.upload(SHARE, "f.bin", local.resolve("f.bin"), false, true));
            check(!Files.exists(served.resolve("f.bin")), "content that failed its digest must not be stored");
            c.ping(); // HASH_MISMATCH comes after END, so the connection survives
            expect(c.upload(SHARE, "f.bin", local.resolve("f.bin"), false, true), 0L); // nothing left to resume
            expect(sha(served.resolve("f.bin")), sha(local.resolve("f.bin")));
        }
    }

    void clientResumesADownloadAndChecksTheWholeFile() throws Exception {
        byte[] data = random(400_000, 11);
        Files.write(served.resolve("f.bin"), data);
        long mtime = Files.getLastModifiedTime(served.resolve("f.bin")).toMillis();
        Path target = local.resolve("f.bin");
        Files.write(local.resolve(".f.bin.portus-part"), Arrays.copyOfRange(data, 0, 123_456));
        Files.writeString(local.resolve(".f.bin.portus-part.meta"), data.length + " " + mtime);
        try (Client c = client()) {
            expect(c.download(SHARE, "f.bin", target, true).resumedFrom(), 123_456L);
            expect(sha(target), sha(served.resolve("f.bin")));

            // A partial copy of a file that has since changed on the server: started over.
            Files.delete(target);
            Files.write(local.resolve(".f.bin.portus-part"), new byte[1000]);
            Files.writeString(local.resolve(".f.bin.portus-part.meta"), data.length + " " + (mtime - 5000));
            expect(c.download(SHARE, "f.bin", target, true).resumedFrom(), 0L);
            expect(sha(target), sha(served.resolve("f.bin")));

            // A partial copy whose bytes are wrong but whose recorded size and time match: only
            // the digest can catch it. Nothing is kept.
            Files.delete(target);
            Files.write(local.resolve(".f.bin.portus-part"), new byte[1000]);
            Files.writeString(local.resolve(".f.bin.portus-part.meta"), data.length + " " + mtime);
            try {
                c.download(SHARE, "f.bin", target, true);
                throw new Failure("a download with the wrong content was accepted");
            } catch (IOException e) {
                check(e.getMessage().contains("SHA-256"), "unexpected failure: " + e);
            }
            check(!Files.exists(target) && !Files.exists(local.resolve(".f.bin.portus-part")), "something was kept");
        }
    }

    void refusesAnUploadThatBreaksItsOwnDeclaration() throws Exception {
        try (Wire w = new Wire().hello()) { // END after 5 of 6 announced bytes
            w.send(FrameType.UPLOAD, new Upload(SHARE, "a.txt", 6, 0).encode());
            w.read(FrameType.UPLOAD_OK);
            w.send(FrameType.DATA, "hello".getBytes());
            w.send(FrameType.END, new byte[32]);
            w.expectError(ErrorCode.MALFORMED_FRAME, true);
            w.expectClosed();
        }
        try (Wire w = new Wire().hello()) { // more DATA than announced
            w.send(FrameType.UPLOAD, new Upload(SHARE, "a.txt", 6, 0).encode());
            w.read(FrameType.UPLOAD_OK);
            w.send(FrameType.DATA, "hello!!".getBytes());
            w.expectError(ErrorCode.MALFORMED_FRAME, true);
        }
        try (Wire w = new Wire().hello()) { // an empty DATA frame
            w.send(FrameType.UPLOAD, new Upload(SHARE, "a.txt", 6, 0).encode());
            w.read(FrameType.UPLOAD_OK);
            w.send(FrameType.DATA, new byte[0]);
            w.expectError(ErrorCode.MALFORMED_FRAME, true);
        }
        try (Wire w = new Wire().hello()) { // a request in the middle of an upload
            w.send(FrameType.UPLOAD, new Upload(SHARE, "a.txt", 6, 0).encode());
            w.read(FrameType.UPLOAD_OK);
            w.send(FrameType.PING, new byte[0]);
            w.expectError(ErrorCode.UNEXPECTED_FRAME, true);
        }
        try (Wire w = new Wire().hello()) { // the wrong digest: refused, but only after END
            w.send(FrameType.UPLOAD, new Upload(SHARE, "a.txt", 6, 0).encode());
            w.read(FrameType.UPLOAD_OK);
            w.send(FrameType.DATA, "hello\n".getBytes());
            w.send(FrameType.END, new byte[32]);
            w.expectError(ErrorCode.HASH_MISMATCH, false);
            w.send(FrameType.PING, new byte[0]);
            w.read(FrameType.PONG);
        }
        check(!Files.exists(served.resolve("a.txt")), "a refused upload was stored");
        try (var staged = Files.list(served.resolve(".portus-staging"))) {
            expect(staged.count(), 0L); // a protocol violation leaves nothing to resume
        }
        try (Client c = client()) {
            Files.write(local.resolve("big"), new byte[0]);
            try (Wire w = new Wire().hello()) {
                w.send(FrameType.UPLOAD, new Upload(SHARE, "big", FAST.maxFileSize() + 1, 0).encode());
                w.expectError(ErrorCode.FILE_TOO_LARGE, false);
            }
            c.ping();
        }
    }

    /**
     * No file-size limit unless one is set; what bounds an upload is the disk (7.6, rule 1). The
     * sizes here are only declared, never written: the refusals come before any data.
     */
    void uploadsAreBoundedByTheDiskNotByAFileSize() throws Exception {
        expect(FileServer.Limits.defaults().maxFileSize(), Long.MAX_VALUE);
        server.close();
        startServer(new FileServer.Limits(600, 600, 2, 600, 1, 120_000, 8, Long.MAX_VALUE, 255, 60 * 60_000L, 2_000, 32, 64, 200, 0));
        try (Wire w = new Wire()) {
            w.send(FrameType.HELLO, new Hello(1, 1).encode());
            expect(HelloOk.parse(w.read(FrameType.HELLO_OK)).maxFileSize(), Long.MAX_VALUE);
        }
        long free = Files.getFileStore(served).getUsableSpace();
        try (Wire w = new Wire().hello()) {
            w.send(FrameType.UPLOAD, new Upload(SHARE, "too-big.mkv", free + (1L << 30), 0).encode());
            w.expectError(ErrorCode.QUOTA_EXCEEDED, false);           // more than the disk has
            long big = free / 10 * 6;
            w.send(FrameType.UPLOAD, new Upload(SHARE, "first.mkv", big, 0).encode());
            w.read(FrameType.UPLOAD_OK);                            // fits, and is now promised
            try (Wire other = new Wire().hello()) {
                other.send(FrameType.UPLOAD, new Upload(SHARE, "second.mkv", big, 0).encode());
                other.expectError(ErrorCode.QUOTA_EXCEEDED, false);   // fits alone, not beside the first
            }
        }
        check(!Files.exists(served.resolve("too-big.mkv")) && !Files.exists(served.resolve("second.mkv")), "a refused upload was stored");
        check(log.stream().anyMatch(l -> l.contains("don't fit on the disk holding")), "the refusal's reason was not logged: " + log);

        server.close();   // keep-free: keeping more than the disk has free refuses even one byte
        startServer(new FileServer.Limits(600, 600, 2, 600, 1, 120_000, 8, Long.MAX_VALUE, 255, 60 * 60_000L, 2_000, 32, 64, 200,
                Files.getFileStore(served).getUsableSpace() + (1L << 30)));
        try (Wire w = new Wire().hello()) {
            w.send(FrameType.UPLOAD, new Upload(SHARE, "one-byte", 1, 0).encode());
            w.expectError(ErrorCode.QUOTA_EXCEEDED, false);
        }
    }

    // ------------------------------------------------------------------ overwrite, rename, delete (7.4, 7.6)

    void replacesAFileOnlyWhenAskedTo() throws Exception {
        Files.writeString(served.resolve("a.txt"), "old");
        Files.writeString(local.resolve("new"), "new content");
        Files.createDirectory(served.resolve("folder"));
        try (Client c = client()) {
            expectRefused(ErrorCode.ALREADY_EXISTS, () -> c.upload(SHARE, "a.txt", local.resolve("new"), false, false));
            expect(Files.readString(served.resolve("a.txt")), "old");
            c.upload(SHARE, "a.txt", local.resolve("new"), true, false);
            expect(Files.readString(served.resolve("a.txt")), "new content");
            expectRefused(ErrorCode.NAME_UNAVAILABLE, () -> c.upload(SHARE, "folder", local.resolve("new"), true, false));

            Files.writeString(served.resolve("b.txt"), "b");
            expectRefused(ErrorCode.ALREADY_EXISTS, () -> c.rename(SHARE, "a.txt", "b.txt", false));
            expectRefused(ErrorCode.NOT_FOUND, () -> c.rename(SHARE, "absent", "c.txt", false));
            expectRefused(ErrorCode.NAME_UNAVAILABLE, () -> c.rename(SHARE, "a.txt", "folder", true));
            c.rename(SHARE, "folder", "renamed-folder", false); // folders are renamed too (7.4)
            check(Files.isDirectory(served.resolve("renamed-folder")), "the folder was not renamed");
            c.rename(SHARE, "a.txt", "a.txt", false); // to itself: fine, nothing changes
            expect(Files.readString(served.resolve("a.txt")), "new content");
            c.rename(SHARE, "a.txt", "c.txt", false);
            check(!Files.exists(served.resolve("a.txt")), "the old name is still there");
            c.rename(SHARE, "c.txt", "b.txt", true);
            expect(Files.readString(served.resolve("b.txt")), "new content");

            expectRefused(ErrorCode.NOT_FOUND, () -> c.delete(SHARE, "absent"));
            c.delete(SHARE, "renamed-folder"); // an empty folder is deleted without RECURSIVE
            c.delete(SHARE, "b.txt");
            expect(c.listAll(SHARE).size(), 0);
        }
    }

    void aFileCreatedDuringAnUploadIsNotReplaced() throws Exception {
        try (Wire w = new Wire().hello()) {
            w.send(FrameType.UPLOAD, new Upload(SHARE, "a.txt", 6, 0).encode());
            w.read(FrameType.UPLOAD_OK);
            Files.writeString(served.resolve("a.txt"), "someone else's"); // appears while the upload is open
            w.send(FrameType.DATA, "hello\n".getBytes());
            w.send(FrameType.END, sha("hello\n".getBytes()));
            w.expectError(ErrorCode.ALREADY_EXISTS, false);
        }
        expect(Files.readString(served.resolve("a.txt")), "someone else's");
    }

    void aNameTakenByAFolderDuringAnUploadIsUnavailableNotExisting() throws Exception {
        for (int flags : new int[]{0, Messages.FLAG_OVERWRITE}) {
            try (Wire w = new Wire().hello()) {
                w.send(FrameType.UPLOAD, new Upload(SHARE, "d" + flags, 6, flags).encode());
                w.read(FrameType.UPLOAD_OK);
                Files.createDirectory(served.resolve("d" + flags)); // appears while the upload is open
                w.send(FrameType.DATA, "hello\n".getBytes());
                w.send(FrameType.END, sha("hello\n".getBytes()));
                w.expectError(ErrorCode.NAME_UNAVAILABLE, false);
            }
            check(Files.isDirectory(served.resolve("d" + flags)), "the folder was replaced");
        }
    }

    /**
     * Section 5.1, rule 11, on a filesystem that takes two spellings for one name (APFS and
     * HFS+ on macOS do, for normalization forms and for case). A file stored under a name
     * this protocol hides must not be reachable through the valid name the filesystem equates
     * with it. Skips where the filesystem keeps the two spellings apart: there is nothing to reach.
     */
    void aFileStoredUnderAHiddenSpellingIsNotReachedThroughAValidOne() throws Exception {
        String nfc = "caf\u00e9.txt";
        String nfd = Normalizer.normalize(nfc, Normalizer.Form.NFD);
        Files.writeString(served.resolve(nfd), "hidden");
        Files.writeString(served.resolve("fine.txt"), "fine");
        if (!Files.exists(served.resolve(nfc))) {
            throw new Skipped("this filesystem keeps the NFC and NFD spellings of a name apart");
        }
        try (Client c = client()) {
            expect(c.listAll(SHARE).stream().map(FileEntry::name).toList(), List.of("fine.txt"));
            expectRefused(ErrorCode.NOT_FOUND, () -> c.download(SHARE, nfc, local.resolve("out"), false));
            expectRefused(ErrorCode.NOT_FOUND, () -> c.delete(SHARE, nfc));
            expectRefused(ErrorCode.NOT_FOUND, () -> c.rename(SHARE, nfc, "taken.txt", true));
            expectRefused(ErrorCode.NAME_UNAVAILABLE, () -> c.rename(SHARE, "fine.txt", nfc, true));
            Files.writeString(local.resolve("new"), "replacement");
            expectRefused(ErrorCode.NAME_UNAVAILABLE, () -> c.upload(SHARE, nfc, local.resolve("new"), true, false));
            expectRefused(ErrorCode.NAME_UNAVAILABLE, () -> c.upload(SHARE, nfc, local.resolve("new"), false, false));
            expect(c.listAll(SHARE).stream().map(FileEntry::name).toList(), List.of("fine.txt"));
        }
        expect(Files.readString(served.resolve(nfd)), "hidden");
        expect(Files.readString(served.resolve("fine.txt")), "fine");
        try (var entries = Files.list(served)) {
            List<String> names = entries.map(p -> p.getFileName().toString()).filter(n -> !n.startsWith(".")).sorted().toList();
            expect(names, java.util.stream.Stream.of(nfd, "fine.txt").sorted().toList());
        }
        // Appearing during an upload makes no difference: the name is taken, not replaced.
        Files.delete(served.resolve(nfd));
        try (Wire w = new Wire().hello()) {
            w.send(FrameType.UPLOAD, new Upload(SHARE, nfc, 6, Messages.FLAG_OVERWRITE).encode());
            w.read(FrameType.UPLOAD_OK);
            Files.writeString(served.resolve(nfd), "hidden");
            w.send(FrameType.DATA, "hello\n".getBytes());
            w.send(FrameType.END, sha("hello\n".getBytes()));
            w.expectError(ErrorCode.NAME_UNAVAILABLE, false);
        }
        expect(Files.readString(served.resolve(nfd)), "hidden");
    }

    /**
     * The same for a folder (5.2, rule 10): stored under a spelling the protocol hides, it is
     * neither listed nor entered, nor made again, through the valid spelling the filesystem
     * takes for it. Runs only where the filesystem equates the spellings (APFS).
     */
    void aFolderStoredUnderAHiddenSpellingIsNotEnteredThroughAValidOne() throws Exception {
        String nfc = "caf\u00e9";
        String nfd = Normalizer.normalize(nfc, Normalizer.Form.NFD);
        Files.createDirectories(served.resolve(nfd));
        Files.writeString(served.resolve(nfd).resolve("inside.txt"), "hidden");
        if (!Files.exists(served.resolve(nfc))) {
            throw new Skipped("this filesystem keeps the NFC and NFD spellings of a name apart");
        }
        Files.writeString(local.resolve("new"), "new");
        try (Client c = client()) {
            expect(c.listAll(SHARE).stream().map(FileEntry::name).toList(), List.of());
            expectRefused(ErrorCode.NOT_FOUND, () -> c.listAll(SHARE, nfc));
            expectRefused(ErrorCode.NOT_FOUND, () -> c.download(SHARE, nfc + "/inside.txt", local.resolve("out"), false));
            expectRefused(ErrorCode.NOT_FOUND, () -> c.upload(SHARE, nfc + "/new.txt", local.resolve("new"), false, false));
            expectRefused(ErrorCode.NOT_FOUND, () -> c.mkdir(SHARE, nfc + "/sub"));
            expectRefused(ErrorCode.NOT_FOUND, () -> c.delete(SHARE, nfc, true));
            expectRefused(ErrorCode.NOT_FOUND, () -> c.rename(SHARE, nfc, "elsewhere", false));
            expectRefused(ErrorCode.NAME_UNAVAILABLE, () -> c.mkdir(SHARE, nfc));
        }
        expect(Files.readString(served.resolve(nfd).resolve("inside.txt")), "hidden");
        try (var entries = Files.list(served.resolve(nfd))) {
            expect(entries.map(p -> p.getFileName().toString()).toList(), List.of("inside.txt"));
        }
    }

    /** The other half of the same rule: a valid name differing only in case is the filesystem's to decide. */
    void aNameDifferingOnlyInCaseIsLeftToTheFilesystem() throws Exception {
        Files.writeString(served.resolve("report.txt"), "lower");
        boolean oneName = Files.exists(served.resolve("REPORT.txt"));
        try (Client c = client()) {
            if (oneName) {
                c.download(SHARE, "REPORT.txt", local.resolve("out"), false);
                expect(Files.readString(local.resolve("out")), "lower");
                c.rename(SHARE, "report.txt", "Report.txt", false); // this is how a spelling is changed
                expect(c.listAll(SHARE).stream().map(FileEntry::name).toList(), List.of("Report.txt"));
            } else {
                expectRefused(ErrorCode.NOT_FOUND, () -> c.download(SHARE, "REPORT.txt", local.resolve("out"), false));
                c.rename(SHARE, "report.txt", "Report.txt", false);
                expect(c.listAll(SHARE).stream().map(FileEntry::name).toList(), List.of("Report.txt"));
            }
        }
    }

    void anUploadInProgressIsInvisibleToOtherRequests() throws Exception {
        Files.writeString(served.resolve("a.txt"), "previous");
        try (Wire w = new Wire().hello(); Client c = client()) {
            w.send(FrameType.UPLOAD, new Upload(SHARE, "a.txt", 6, Messages.FLAG_OVERWRITE).encode());
            w.read(FrameType.UPLOAD_OK);
            w.send(FrameType.DATA, "hel".getBytes());

            Files.writeString(local.resolve("f"), "x");
            expectRefused(ErrorCode.BUSY, () -> c.upload(SHARE, "a.txt", local.resolve("f"), true, false));
            expect(c.listAll(SHARE).stream().map(f -> f.name() + ":" + f.size()).toList(), List.of("a.txt:8"));
            c.download(SHARE, "a.txt", local.resolve("got"), false);
            expect(Files.readString(local.resolve("got")), "previous");
            c.rename(SHARE, "a.txt", "kept.txt", false);     // none of these is refused or delayed
            expectRefused(ErrorCode.NOT_FOUND, () -> c.delete(SHARE, "a.txt"));

            w.send(FrameType.DATA, "lo\n".getBytes());
            w.send(FrameType.END, sha("hello\n".getBytes()));
            w.read(FrameType.OK);
            expect(Files.readString(served.resolve("a.txt")), "hello\n");
            expect(Files.readString(served.resolve("kept.txt")), "previous");
            c.upload(SHARE, "a.txt", local.resolve("f"), true, false); // no longer BUSY
        }
    }

    void aDownloadSeesOneVersionOfAFile() throws Exception {
        byte[] original = random(8 * 1024 * 1024, 5);
        Files.write(served.resolve("f.bin"), original);
        Files.write(local.resolve("other"), random(1000, 6));
        try (Wire w = new Wire().hello(); Client c = client()) {
            w.send(FrameType.DOWNLOAD, new Download(SHARE, "f.bin", 0).encode());
            w.read(FrameType.DOWNLOAD_OK);
            ByteArrayOutputStream got = new ByteArrayOutputStream();
            got.writeBytes(w.read(FrameType.DATA));
            // While the download is under way the name is replaced, then removed. Windows can't
            // replace a file that is open: there the upload is refused,
            // and the server's log says why.
            if (WINDOWS) {
                try {
                    c.upload(SHARE, "f.bin", local.resolve("other"), true, false);
                    throw new Failure("Windows replaced a file that was open");
                } catch (RequestFailedException refused) {
                    expect(refused.error, ErrorCode.STORAGE_ERROR);
                }
                check(log.stream().anyMatch(l -> l.contains("open in another program")), "the log doesn't say the file was open: " + log);
            } else {
                c.upload(SHARE, "f.bin", local.resolve("other"), true, false);
            }
            c.delete(SHARE, "f.bin");
            while (true) {
                Frame f = w.readFrame();
                if (f.type == FrameType.END) {
                    expect(hex(End.parse(f.payload).sha256()), hex(sha(original)));
                    break;
                }
                got.writeBytes(f.payload);
            }
            expect(hex(sha(got.toByteArray())), hex(sha(original)));
        }
    }

    /**
     * Another program writing into a file while it is downloaded would leave bytes from two
     * versions under one digest; the server notices and ends the download with an error instead.
     */
    void aDownloadOfAFileWrittenIntoMeanwhileEndsWithAnError() throws Exception {
        Path f = served.resolve("growing.bin");
        Files.write(f, random(8 * 1024 * 1024, 7));
        try (Wire w = new Wire().hello()) {
            w.send(FrameType.DOWNLOAD, new Download(SHARE, "growing.bin", 0).encode());
            w.read(FrameType.DOWNLOAD_OK);
            w.read(FrameType.DATA);
            try (var file = java.nio.channels.FileChannel.open(f, StandardOpenOption.WRITE)) {
                file.write(java.nio.ByteBuffer.wrap(new byte[]{1, 2, 3}), 8 * 1024 * 1024 - 3);
            }
            // A coarse clock could leave the time unchanged; the write is what is being tested.
            Files.setLastModifiedTime(f, FileTime.fromMillis(Files.getLastModifiedTime(f).toMillis() + 2000));
            while (true) {
                Frame frame = w.readFrame();
                check(frame.type != FrameType.END, "a download whose file was written into ended as if whole");
                if (frame.type == FrameType.ERROR) {
                    ErrorMessage error = ErrorMessage.parse(frame.payload);
                    expect(ErrorCode.lookup(error.code()), ErrorCode.STORAGE_ERROR);
                    check(error.fatal(), "the error does not close the connection");
                    break;
                }
            }
        }
    }

    // ------------------------------------------------------------------ hard links

    /**
     * A hard link in a share can be another name of a file outside it, made by anyone who can
     * write into the share on the server. Such a file is not shown, read or changed unless the
     * share allows hard links; then it is served like any other.
     */
    void aFileWithAnotherNameIsServedOnlyWhereTheShareAllowsIt() throws Exception {
        if (WINDOWS) throw new Skipped("Java can't read a file's link count on Windows, so the server can't tell a hard link there");
        Path secret = Files.writeString(root.resolve("secret.txt"), "outside the share\n");
        Files.createLink(served.resolve("linked.txt"), secret);
        Files.writeString(served.resolve("plain.txt"), "inside\n");
        Files.writeString(local.resolve("new.txt"), "new\n");
        try (Client c = client()) {
            expect(c.listAll(SHARE).stream().map(FileEntry::name).toList(), List.of("plain.txt"));
            expectRefused(ErrorCode.NOT_FOUND, () -> c.download(SHARE, "linked.txt", local.resolve("got"), false));
            expectRefused(ErrorCode.NOT_FOUND, () -> c.rename(SHARE, "linked.txt", "moved.txt", false));
            expectRefused(ErrorCode.NOT_FOUND, () -> c.delete(SHARE, "linked.txt"));
            expectRefused(ErrorCode.NAME_UNAVAILABLE, () -> c.upload(SHARE, "linked.txt", local.resolve("new.txt"), true, false));
        }
        check(!Files.exists(local.resolve("got")), "a hard-linked file was downloaded");
        expect(Files.readString(secret), "outside the share\n");
        check(log.stream().anyMatch(l -> l.contains("linked.txt") && l.contains("hard link")), "the log doesn't say why the file is hidden: " + log);

        server.close();
        server = TestKeys.serveToAll(List.of(new FileServer.Share(SHARE, served, true, 0, true)),
                new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), FAST, log::add,
                TestKeys.SERVER, TestKeys.authorizeAliceAndBob(root.resolve("authorized_keys")), System::currentTimeMillis);
        server.start();
        try (Client c = client()) {
            expect(c.listAll(SHARE).stream().map(FileEntry::name).toList(), List.of("linked.txt", "plain.txt"));
            c.download(SHARE, "linked.txt", local.resolve("got"), false);
            expect(Files.readString(local.resolve("got")), "outside the share\n");
        }
    }

    /**
     * A partial upload given another name, a hard link to a file the server can write, is never
     * resumed: appending would write into that file. The upload starts over, and the other file
     * is left as it was. Wherever the system has permissions, staging is the server's alone.
     */
    void aPartialUploadWithAnotherNameIsNeverWrittenInto() throws Exception {
        if (WINDOWS) throw new Skipped("Java can't read a file's link count on Windows, so the server can't tell a hard link there");
        byte[] data = random(100_000, 11);
        Files.write(local.resolve("f.bin"), data);
        try (Wire w = new Wire().hello()) {
            w.send(FrameType.UPLOAD, new Upload(SHARE, "f.bin", data.length, Messages.FLAG_RESUME).encode());
            w.read(FrameType.UPLOAD_OK);
            w.send(FrameType.DATA, Arrays.copyOfRange(data, 0, 40_000));
        }
        waitFor(() -> log.stream().anyMatch(l -> l.contains("kept for resume")), "the partial upload to be kept");
        Path staging = served.resolve(".portus-staging");
        if (FileSystems.getDefault().supportedFileAttributeViews().contains("posix")) {
            expect(java.nio.file.attribute.PosixFilePermissions.toString(Files.getPosixFilePermissions(staging)), "rwx------");
        }
        Path partial;
        try (var parts = Files.list(staging)) {
            partial = parts.filter(p -> p.getFileName().toString().endsWith(".part")).findFirst().orElseThrow();
        }
        Path victim = Files.write(root.resolve("victim.bin"), Arrays.copyOfRange(data, 0, 40_000)); // the same length, so it looks resumable
        Files.delete(partial);
        Files.createLink(partial, victim);
        try (Client c = client()) {
            expect(c.upload(SHARE, "f.bin", local.resolve("f.bin"), false, true), 0L); // started over
        }
        expect(sha(served.resolve("f.bin")), sha(local.resolve("f.bin")));
        expect(Files.size(victim), 40_000L);
        expect(hex(sha(Files.readAllBytes(victim))), hex(sha(Arrays.copyOfRange(data, 0, 40_000))));
    }

    // ------------------------------------------------------------------ listing (7.3)

    void listsMoreThan255FilesInPages() throws Exception {
        List<String> names = new ArrayList<>();
        for (int i = 0; i < 1000; i++) names.add(String.format("file-%04d.txt", i));
        names.addAll(List.of("B", "a", "\u00e9", "\uffee", "\ud83d\ude00", "Z"));
        for (String name : names) Files.writeString(served.resolve(name), name);
        Files.createDirectory(served.resolve("a-folder"));
        trySymlink(served.resolve("a-link"), served.resolve("a")); // without the privilege on Windows, paging is still checked
        names.add("a-folder"); // folders are listed with the files (7.3); links never are
        names.sort(Comparator.comparing(n -> n.getBytes(StandardCharsets.UTF_8), Arrays::compareUnsigned));
        check(names.indexOf("\uffee") < names.indexOf("\ud83d\ude00"), "code point order puts U+FFEE before U+1F600");

        try (Client c = client()) {
            expect(c.listAll(SHARE).stream().map(FileEntry::name).toList(), names);
            expect(c.listAll(SHARE).stream().filter(FileEntry::folder).map(FileEntry::name).toList(), List.of("a-folder"));

            List<String> paged = new ArrayList<>();
            String after = "";
            int pages = 0;
            while (true) {
                ListPage page = c.list(SHARE, after, 100);
                check(page.files().size() <= 100, "a page of " + page.files().size());
                page.files().forEach(f -> paged.add(f.name()));
                pages++;
                if (!page.more()) break;
                after = paged.get(paged.size() - 1);
            }
            expect(paged, names);
            expect(pages, 11);
            // `after` need not exist, and the last name has nothing after it.
            expect(c.list(SHARE, "file-0500", 1).files().get(0).name(), "file-0500.txt");
            ListPage end = c.list(SHARE, names.get(names.size() - 1), 0);
            expect(end.files().size(), 0);
            expect(end.more(), false);
        }
        // A page is never larger than one frame, and never empty while files remain.
        try (Wire w = new Wire().hello()) {
            w.send(FrameType.LIST, new ListRequest(SHARE, "", 0).encode());
            Frame f = w.readFrame();
            check(f.payload.length <= Frames.MAX_PAYLOAD, "a page of " + f.payload.length + " bytes");
        }
    }

    void listsSizesBeyond32Bits() throws Exception {
        Path big = served.resolve("big.bin");
        try (var file = new java.io.RandomAccessFile(big.toFile(), "rw")) {
            file.setLength(5L << 30); // sparse: no blocks are written
        } catch (IOException e) {
            throw new Skipped("this filesystem can't hold a 5 GiB sparse file: " + e.getMessage());
        }
        try (Client c = client()) {
            expect(c.listAll(SHARE).get(0).size(), 5L << 30);
            expect(c.listShares().get(0).used(), 5L << 30);
        }
    }

    // ------------------------------------------------------------------ shares (7, 7.2)

    void checksEveryRequestAgainstItsShare() throws Exception {
        Files.writeString(readOnly.resolve("doc.txt"), "read me");
        Files.writeString(local.resolve("f"), "x");
        try (Client c = client()) {
            List<ShareEntry> shares = c.listShares();
            expect(shares.stream().map(s -> s.name() + ":" + s.access()).toList(), List.of("files:2", "library:1"));
            expect(shares.get(1).used(), 7L);

            for (String unknown : List.of("nope", "Files", "x".repeat(65), "a/b")) { // one answer for all
                expectRefused(ErrorCode.ACCESS_DENIED, () -> c.list(unknown, "", 0));
                expectRefused(ErrorCode.ACCESS_DENIED, () -> c.upload(unknown, "f", local.resolve("f"), false, false));
                expectRefused(ErrorCode.ACCESS_DENIED, () -> c.delete(unknown, "../x")); // access is checked before the name
            }
            expect(c.listAll("library").get(0).name(), "doc.txt");
            c.download("library", "doc.txt", local.resolve("doc"), false);
            expect(Files.readString(local.resolve("doc")), "read me");
            expectRefused(ErrorCode.READ_ONLY, () -> c.upload("library", "f", local.resolve("f"), true, false));
            expectRefused(ErrorCode.READ_ONLY, () -> c.delete("library", "doc.txt"));
            expectRefused(ErrorCode.READ_ONLY, () -> c.rename("library", "doc.txt", "x", false));
            expectRefused(ErrorCode.READ_ONLY, () -> c.delete("library", "a/b")); // and before the name here too
            expect(Files.readString(readOnly.resolve("doc.txt")), "read me");
        }
    }

    // ------------------------------------------------------------------ folders (5.2, 7.3, 7.4)

    /** Making, listing, moving and deleting folders, with every refusal 7.4 lists. */
    void foldersAreMadeListedMovedAndDeleted() throws Exception {
        Files.writeString(local.resolve("e1"), "episode");
        Files.writeString(served.resolve("a.txt"), "a");
        String season = "Shows/Firefly (2002)/Season 01";
        try (Client c = client()) {
            c.mkdir(SHARE, "Shows");
            c.mkdir(SHARE, "Shows/Firefly (2002)");
            c.mkdir(SHARE, season);
            check(Files.isDirectory(served.resolve(season)), "the folders were not made");
            expectRefused(ErrorCode.ALREADY_EXISTS, () -> c.mkdir(SHARE, "Shows"));
            expectRefused(ErrorCode.ALREADY_EXISTS, () -> c.mkdir(SHARE, "a.txt"));
            expectRefused(ErrorCode.NOT_FOUND, () -> c.mkdir(SHARE, "Missing/x")); // one folder at a time

            c.upload(SHARE, season + "/e1.mkv", local.resolve("e1"), false, false);
            expect(Files.readString(served.resolve(season).resolve("e1.mkv")), "episode");
            expectRefused(ErrorCode.NOT_FOUND, () -> c.upload(SHARE, "Nope/e.mkv", local.resolve("e1"), false, false));
            expectRefused(ErrorCode.NAME_UNAVAILABLE, () -> c.upload(SHARE, "Shows", local.resolve("e1"), true, false));

            List<FileEntry> top = c.listAll(SHARE);
            expect(top.stream().map(e -> e.name() + (e.folder() ? "/" : "")).toList(), List.of("Shows/", "a.txt"));
            expect(top.get(0).size(), 0L);
            expect(c.listAll(SHARE, "Shows").stream().map(FileEntry::name).toList(), List.of("Firefly (2002)"));
            expect(c.listAll(SHARE, season).get(0), new FileEntry("e1.mkv", false, 7,
                    Files.getLastModifiedTime(served.resolve(season).resolve("e1.mkv")).toMillis()));
            expectRefused(ErrorCode.NOT_FOUND, () -> c.list(SHARE, "a.txt", "", 0));
            expectRefused(ErrorCode.NOT_FOUND, () -> c.list(SHARE, "Nope", "", 0));
            c.download(SHARE, season + "/e1.mkv", local.resolve("back"), false);
            expect(Files.readString(local.resolve("back")), "episode");
            expectRefused(ErrorCode.NOT_FOUND, () -> c.download(SHARE, "Shows", local.resolve("x"), false));
            expect(c.listShares().get(0).used(), 8L); // a.txt and e1.mkv: every folder counts (7.2)

            c.rename(SHARE, "a.txt", "Shows/a.txt", false); // a move
            check(Files.exists(served.resolve("Shows/a.txt")) && !Files.exists(served.resolve("a.txt")), "a.txt was not moved");
            expectRefused(ErrorCode.INVALID_MOVE, () -> c.rename(SHARE, "Shows", "Shows/x", false));
            expectRefused(ErrorCode.INVALID_MOVE, () -> c.rename(SHARE, "Shows", season + "/Shows", false));
            expectRefused(ErrorCode.NOT_FOUND, () -> c.rename(SHARE, "Shows/a.txt", "Nope/a.txt", false));
            c.mkdir(SHARE, "Other");
            Files.writeString(served.resolve("f.txt"), "f");
            expectRefused(ErrorCode.NAME_UNAVAILABLE, () -> c.rename(SHARE, "Other", "Shows", false)); // nothing replaces a folder
            expectRefused(ErrorCode.NAME_UNAVAILABLE, () -> c.rename(SHARE, "f.txt", "Other", true));
            expectRefused(ErrorCode.ALREADY_EXISTS, () -> c.rename(SHARE, "Other", "f.txt", true));   // a folder replaces nothing
            c.rename(SHARE, "Other", "Shows/Other", false);
            check(Files.isDirectory(served.resolve("Shows/Other")), "the folder was not moved");
            c.rename(SHARE, "Shows/Other", "Shows/Other", false); // to itself: nothing changes

            Files.writeString(served.resolve(season).resolve(".DS_Store"), "x"); // not shown, still deleted
            Path outside = Files.createDirectories(root.resolve("outside"));
            Files.writeString(outside.resolve("keep.txt"), "keep");
            if (!trySymlink(served.resolve("Shows/out"), outside)) junction(served.resolve("Shows/out"), outside); // Windows without the privilege
            expectRefused(ErrorCode.FOLDER_NOT_EMPTY, () -> c.delete(SHARE, "Shows"));
            check(Files.exists(served.resolve(season).resolve("e1.mkv")), "a refused delete removed something");
            c.delete(SHARE, "Shows", true);
            check(!Files.exists(served.resolve("Shows")), "the folder is still there");
            expect(Files.readString(outside.resolve("keep.txt")), "keep"); // the link went, not what it led to
            check(log.stream().anyMatch(l -> l.contains("DELETE folder \"Shows\"") && l.contains("3 files")),
                    "the delete's count was not logged: " + log);
            expect(c.listAll(SHARE).stream().map(FileEntry::name).toList(), List.of("f.txt"));
        }
    }

    /** 5.2, rule 10: a link is followed at no level, whatever the request. */
    void noRequestFollowsALinkAtAnyLevel() throws Exception {
        Path outside = Files.createDirectories(root.resolve("outside"));
        Files.writeString(outside.resolve("secret.txt"), "secret");
        symlink(served.resolve("link-dir"), outside);
        Files.writeString(local.resolve("f"), "x");
        Files.writeString(served.resolve("x.txt"), "x");
        try (Client c = client()) {
            expectRefused(ErrorCode.NOT_FOUND, () -> c.list(SHARE, "link-dir", "", 0));
            expectRefused(ErrorCode.NOT_FOUND, () -> c.download(SHARE, "link-dir/secret.txt", local.resolve("s"), false));
            expectRefused(ErrorCode.NOT_FOUND, () -> c.upload(SHARE, "link-dir/new.txt", local.resolve("f"), false, false));
            expectRefused(ErrorCode.NOT_FOUND, () -> c.mkdir(SHARE, "link-dir/x"));
            expectRefused(ErrorCode.NOT_FOUND, () -> c.delete(SHARE, "link-dir/secret.txt", true));
            expectRefused(ErrorCode.NOT_FOUND, () -> c.rename(SHARE, "link-dir/secret.txt", "stolen.txt", false));
            expectRefused(ErrorCode.NOT_FOUND, () -> c.rename(SHARE, "x.txt", "link-dir/x.txt", false));
            expectRefused(ErrorCode.NOT_FOUND, () -> c.delete(SHARE, "link-dir", true));      // the link itself
            expectRefused(ErrorCode.NAME_UNAVAILABLE, () -> c.mkdir(SHARE, "link-dir"));
            expect(c.listAll(SHARE).stream().map(FileEntry::name).toList(), List.of("x.txt"));
        }
        try (var left = Files.list(outside)) {
            expect(left.map(p -> p.getFileName().toString()).toList(), List.of("secret.txt"));
        }
        expect(Files.readString(outside.resolve("secret.txt")), "secret");
    }

    /**
     * 5.2 rule 10 and threat model T4, for Windows junctions, through which a client could
     * otherwise list, read and write outside the share while the audit log recorded it as inside. The JDK reports a junction as a directory that is also
     * "other", not as a link, so the symbolic-link tests never saw it. A junction is made with
     * {@code mklink /J}, which needs no privilege. Windows only: junctions exist nowhere else.
     */
    void noRequestEntersAJunctionAndADeleteLeavesItsTargetAlone() throws Exception {
        if (!WINDOWS) throw new Skipped("junctions exist only on Windows");
        Path outside = Files.createDirectories(root.resolve("junction-target"));
        Files.writeString(outside.resolve("outside.txt"), "outside");
        junction(served.resolve("probe"), outside);
        Files.createDirectories(served.resolve("Shows"));
        Files.writeString(served.resolve("Shows/e1.mkv"), "e1");
        junction(served.resolve("Shows/probe"), outside);
        Files.writeString(local.resolve("f"), "x");
        Files.writeString(served.resolve("x.txt"), "x");
        try (Client c = client()) {
            expect(c.listAll(SHARE).stream().map(FileEntry::name).toList(), List.of("Shows", "x.txt"));
            expect(c.listAll(SHARE, "Shows").stream().map(FileEntry::name).toList(), List.of("e1.mkv"));
            expectRefused(ErrorCode.NOT_FOUND, () -> c.list(SHARE, "probe", "", 0));
            expectRefused(ErrorCode.NOT_FOUND, () -> c.download(SHARE, "probe/outside.txt", local.resolve("s"), false));
            expectRefused(ErrorCode.NOT_FOUND, () -> c.upload(SHARE, "probe/new.txt", local.resolve("f"), false, false));
            expectRefused(ErrorCode.NOT_FOUND, () -> c.mkdir(SHARE, "probe/x"));
            expectRefused(ErrorCode.NOT_FOUND, () -> c.delete(SHARE, "probe/outside.txt", true));
            expectRefused(ErrorCode.NOT_FOUND, () -> c.rename(SHARE, "probe/outside.txt", "stolen.txt", false));
            expectRefused(ErrorCode.NOT_FOUND, () -> c.rename(SHARE, "x.txt", "probe/x.txt", false));
            expectRefused(ErrorCode.NOT_FOUND, () -> c.delete(SHARE, "probe", true));          // the junction itself
            expectRefused(ErrorCode.NAME_UNAVAILABLE, () -> c.mkdir(SHARE, "probe"));
            // A folder holding a junction goes with RECURSIVE: the junction is removed, its target is not entered.
            c.delete(SHARE, "Shows", true);
        }
        check(!Files.exists(served.resolve("Shows"), LinkOption.NOFOLLOW_LINKS), "the folder is still there");
        try (var left = Files.list(outside)) {
            expect(left.map(p -> p.getFileName().toString()).toList(), List.of("outside.txt"));
        }
        expect(Files.readString(outside.resolve("outside.txt")), "outside");
    }

    /**
     * The staging folder, where every upload's bytes go first, is used only if it is a folder
     * itself. A link (or, on Windows, a junction) put in its place would send those bytes, and
     * the sweep of old partial uploads, wherever it points.
     */
    void aStagingFolderReplacedByALinkIsNotUsed() throws Exception {
        Path outside = Files.createDirectories(root.resolve("elsewhere"));
        Path staging = served.resolve(".portus-staging");
        if (Files.exists(staging)) Files.delete(staging);
        try {
            Files.createSymbolicLink(staging, outside);
        } catch (UnsupportedOperationException | java.nio.file.FileSystemException e) {
            if (!WINDOWS) throw e;
            junction(staging, outside);
        }
        Files.writeString(local.resolve("f"), "payload");
        try (Client c = client()) {
            expectRefused(ErrorCode.STORAGE_ERROR, () -> c.upload(SHARE, "a.txt", local.resolve("f"), false, false));
        }
        try (var left = Files.list(outside)) {
            expect(left.count(), 0L);
        }
        check(!Files.exists(served.resolve("a.txt")), "stored through a staging folder that is a link");
    }

    /** 7.2: what a junction points to is not counted against the share (nor walked for every upload). */
    void aJunctionDoesNotCountAgainstTheShare() throws Exception {
        if (!WINDOWS) throw new Skipped("junctions exist only on Windows");
        Path outside = Files.createDirectories(root.resolve("big-elsewhere"));
        Files.write(outside.resolve("big.bin"), new byte[1 << 20]);
        junction(served.resolve("linked"), outside);
        Files.writeString(served.resolve("x.txt"), "xyz");
        try (Client c = client()) {
            expect(c.listShares().get(0).used(), 3L);
        }
    }

    private static final boolean WINDOWS = System.getProperty("os.name", "").startsWith("Windows");

    /**
     * A symbolic link. Windows lets only an administrator, or anyone with Developer Mode on, make
     * one, so there a test that needs it is skipped with the reason rather than failed.
     */
    private static void symlink(Path link, Path target) throws IOException {
        if (!trySymlink(link, target)) {
            throw new Skipped("making a symbolic link on Windows needs Developer Mode or an administrator");
        }
    }

    /** {@link #symlink}, or false where Windows refuses to make one. */
    private static boolean trySymlink(Path link, Path target) throws IOException {
        try {
            Files.createSymbolicLink(link, target);
            return true;
        } catch (java.nio.file.FileSystemException e) {
            if (WINDOWS) return false;
            throw e;
        }
    }

    /** A Windows junction at {@code link} to the folder {@code target}, as {@code mklink /J} makes it. */
    private static void junction(Path link, Path target) throws Exception {
        Process p = new ProcessBuilder("cmd", "/c", "mklink", "/J", link.toString(), target.toString())
                .redirectErrorStream(true).start();
        String out = new String(p.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
        check(p.waitFor() == 0, "mklink /J failed: " + out);
        BasicFileAttributes a = Files.readAttributes(link, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
        check(a.isDirectory() && a.isOther() && !a.isSymbolicLink(), "a junction no longer looks as it did to the JDK");
    }

    /** 7 and 7.6, rule 8: an upload whose folder is deleted while it runs is refused at its END. */
    void anUploadWhoseFolderGoesAwayIsRefusedAtTheEnd() throws Exception {
        byte[] content = "hello\n".getBytes(StandardCharsets.UTF_8);
        try (Client c = client(); Wire w = new Wire().hello()) {
            c.mkdir(SHARE, "Season");
            w.send(FrameType.UPLOAD, new Upload(SHARE, "Season/e.mkv", content.length, 0).encode());
            w.read(FrameType.UPLOAD_OK);
            c.delete(SHARE, "Season");                 // empty: the upload isn't there yet (7)
            w.send(FrameType.DATA, content);
            w.send(FrameType.END, new End(MessageDigest.getInstance("SHA-256").digest(content)).encode());
            w.expectError(ErrorCode.NOT_FOUND, false);
            w.send(FrameType.PING, new byte[0]);
            w.read(FrameType.PONG);
        }
        check(!Files.exists(served.resolve("Season")), "the folder came back");
        try (var staged = Files.list(served.resolve(".portus-staging"))) {
            expect(staged.count(), 0L);                // and the upload was discarded
        }
    }

    void servesOnlyFilesAndFoldersAndNeverALink() throws Exception {
        Path outside = Files.writeString(root.resolve("secret.txt"), "outside");
        symlink(served.resolve("link-out"), outside);
        Files.writeString(served.resolve("real.txt"), "real");
        symlink(served.resolve("link-in"), served.resolve("real.txt"));
        Files.createDirectory(served.resolve("dir"));
        Files.writeString(local.resolve("f"), "x");
        try (Client c = client()) {
            expect(c.listAll(SHARE).stream().map(FileEntry::name).toList(), List.of("dir", "real.txt"));
            for (String name : List.of("link-out", "link-in", "dir")) {
                expectRefused(ErrorCode.NOT_FOUND, () -> c.download(SHARE, name, local.resolve("x"), false));
                if (!name.equals("dir")) expectRefused(ErrorCode.NOT_FOUND, () -> c.delete(SHARE, name));
                expectRefused(ErrorCode.NAME_UNAVAILABLE, () -> c.upload(SHARE, name, local.resolve("f"), true, false));
            }
            expect(Files.readString(outside), "outside");
        }
    }

    // ------------------------------------------------------------------ errors and the log (8)

    void logsTheReasonForEveryError() throws Exception {
        try (Wire w = new Wire().hello()) {
            w.send(FrameType.DELETE, new Delete(SHARE, "a\n[#99] forged").encode());
            w.expectError(ErrorCode.INVALID_NAME, false);
            w.send(FrameType.DELETE, new Delete("nope", "a").encode());
            w.expectError(ErrorCode.ACCESS_DENIED, false);
            w.sendRaw(h("13 00000001 00"));
            w.expectError(ErrorCode.MALFORMED_FRAME, true);
        }
        waitFor(() -> log.stream().anyMatch(l -> l.contains("ERROR MALFORMED_FRAME (fatal)")), "the fatal error to be logged");
        check(log.stream().anyMatch(l -> l.contains("ERROR INVALID_NAME") && l.contains("control character U+000A")),
                "no reason logged for INVALID_NAME: " + log);
        check(log.stream().anyMatch(l -> l.contains("ERROR ACCESS_DENIED") && l.contains("no share \"nope\"")),
                "no reason logged for ACCESS_DENIED: " + log);
        check(log.stream().anyMatch(l -> l.contains("PING must have no payload")), "no reason logged for the malformed frame: " + log);
        check(log.stream().noneMatch(l -> l.startsWith("[#99]")), "a name forged a log line: " + log);
        try (Wire w = new Wire()) { // closed without an ERROR frame: logged too
            w.sendRaw(h("01 05 61 2e 74 78 74"));
            w.expectClosedWithNothingSent();
        }
        waitFor(() -> log.stream().anyMatch(l -> l.contains("not a Portus HELLO")), "the silent close to be logged");
    }

    // ------------------------------------------------------------------ limits (9)

    void closesAnIdleConnection() throws Exception {
        try (Wire w = new Wire().hello()) {
            long start = System.nanoTime();
            w.expectError(ErrorCode.TIMEOUT, true); // nothing sent: idle_timeout_s (2 s here) passes
            long waited = (System.nanoTime() - start) / 1_000_000;
            check(waited >= 1500 && waited < 6000, "closed after " + waited + " ms");
            w.expectClosed();
        }
        try (Wire w = new Wire().hello()) { // PING restarts the timer
            for (int i = 0; i < 4; i++) {
                Thread.sleep(800);
                w.send(FrameType.PING, new byte[0]);
                w.read(FrameType.PONG);
            }
        }
    }

    void closesAFrameThatTricklesIn() throws Exception {
        try (Wire w = new Wire().hello()) {
            // A LIST frame announcing 300 bytes, sent a byte at a time, each well inside any
            // per-read timeout: the frame as a whole still has to arrive within 600 ms.
            w.sendRaw(h("22 0000012c"));
            long start = System.nanoTime();
            try {
                for (int i = 0; i < 300; i++) {
                    w.sendRaw(new byte[]{0});
                    Thread.sleep(50);
                }
            } catch (IOException closedByServer) {
                // expected once the server gives up
            }
            long took = (System.nanoTime() - start) / 1_000_000;
            check(took < 5000, "the server let a frame trickle for " + took + " ms");
        }
        waitFor(() -> log.stream().anyMatch(l -> l.contains("ERROR TIMEOUT") && l.contains("LIST frame")), "the timeout to be logged");
    }

    void closesAnUploadThatStallsAndKeepsItForResume() throws Exception {
        try (Wire w = new Wire().hello()) {
            w.send(FrameType.UPLOAD, new Upload(SHARE, "a.bin", 100_000, Messages.FLAG_RESUME).encode());
            w.read(FrameType.UPLOAD_OK);
            w.send(FrameType.DATA, new byte[40_000]);
            w.expectError(ErrorCode.TIMEOUT, true); // no more data: the stall time (600 ms) passes
        }
        try (Wire w = new Wire().hello()) {
            w.send(FrameType.UPLOAD, new Upload(SHARE, "a.bin", 100_000, Messages.FLAG_RESUME).encode());
            expect(UploadOk.parse(w.read(FrameType.UPLOAD_OK)).offset(), 40_000L);
        }
    }

    void cutsOffATransferBelowTheMinimumRate() throws Exception {
        server.close();
        // At least 10 MiB/s once a transfer has run for 400 ms.
        startServer(new FileServer.Limits(600, 600, 2, 600, 10L * 1024 * 1024, 400, 8, 64L * 1024 * 1024, 255,
                60 * 60_000L, 2_000, 32, 64, 200, 0));
        try (Wire w = new Wire().hello()) {
            w.send(FrameType.UPLOAD, new Upload(SHARE, "slow.bin", 1_000_000, 0).encode());
            w.read(FrameType.UPLOAD_OK);
            long start = System.nanoTime();
            try {
                for (int i = 0; i < 100; i++) { // steady, never stalled, far too slow
                    w.send(FrameType.DATA, new byte[1000]);
                    Thread.sleep(100);
                }
                throw new Failure("a transfer at 10 KB/s ran for 10 s");
            } catch (IOException closedByServer) {
                check((System.nanoTime() - start) / 1_000_000 < 5000, "cut off too late");
            }
        }
        waitFor(() -> log.stream().anyMatch(l -> l.contains("ERROR TIMEOUT") && l.contains("slower on average")), "the cutoff to be logged");
    }

    void closesADownloadWhoseClientStopsReading() throws Exception {
        Files.write(served.resolve("big.bin"), new byte[48 * 1024 * 1024]);
        try (Wire w = new Wire().hello()) {
            w.send(FrameType.DOWNLOAD, new Download(SHARE, "big.bin", 0).encode());
            w.read(FrameType.DOWNLOAD_OK);
            // Reads nothing more. The server's writes block once the buffers fill.
            waitFor(() -> log.stream().anyMatch(l -> l.contains("download of \"big.bin\" stopped")), "the stalled download to be closed");
        }
        try (Client c = client()) {
            c.ping(); // and the server is unharmed
        }
    }

    // ------------------------------------------------------------------ many clients, restarts

    /** One client hanging up mid-download, or stalling mid-frame, doesn't hold up another. */
    void oneClientHangingUpOrStallingDoesNotHoldUpOthers() throws Exception {
        Files.write(served.resolve("big.bin"), random(8 * 1024 * 1024, 11));
        try (Wire gone = new Wire().hello()) { // takes one DATA frame of a download and hangs up
            gone.send(FrameType.DOWNLOAD, new Download(SHARE, "big.bin", 0).encode());
            gone.read(FrameType.DOWNLOAD_OK);
            gone.readFrameBytes();
        }
        try (Wire stalled = new Wire().hello(); Client other = client()) {
            stalled.sendRaw(h("12 00")); // two bytes of a frame header, then nothing
            long start = System.nanoTime();
            other.ping();
            expect(other.listAll(SHARE).size(), 1);
            long ms = (System.nanoTime() - start) / 1_000_000;
            check(ms < FAST.frameMs() / 2, "answered in " + ms + " ms while another client was stalled");
            other.download(SHARE, "big.bin", local.resolve("big.bin"), false);
        }
        expect(sha(local.resolve("big.bin")), sha(served.resolve("big.bin")));
    }

    /**
     * Uploads that start together each make sure the staging folder exists; none may take
     * another's new folder for a link.
     */
    void theStagingFolderIsMadeOnceWhenUploadsStartTogether() throws Exception {
        for (int round = 0; round < 100; round++) {
            Path staging = Files.createDirectory(root.resolve("race-" + round)).resolve(".portus-staging");
            java.util.concurrent.CyclicBarrier together = new java.util.concurrent.CyclicBarrier(8);
            List<Throwable> failures = new CopyOnWriteArrayList<>();
            List<Thread> threads = new ArrayList<>();
            for (int i = 0; i < 8; i++) {
                threads.add(Thread.ofPlatform().start(() -> {
                    try {
                        together.await();
                        portus.server.FileServer.createStaging(staging);
                    } catch (Throwable t) {
                        failures.add(t);
                    }
                }));
            }
            for (Thread t : threads) t.join(10_000);
            check(failures.isEmpty(), "round " + round + ": " + failures);
        }
    }

    /** As many clients as the server allows, all uploading at once. */
    void servesManyClientsAtOnce() throws Exception {
        int clients = FAST.maxConnections();
        for (int i = 0; i < clients; i++) Files.write(local.resolve("f" + i), random(200_000 + i, i));
        List<Throwable> failures = new CopyOnWriteArrayList<>();
        List<Thread> threads = new ArrayList<>();
        for (int i = 0; i < clients; i++) {
            int n = i;
            threads.add(Thread.ofVirtual().start(() -> {
                try (Client c = client()) {
                    c.upload(SHARE, "f" + n, local.resolve("f" + n), false, false);
                } catch (Throwable t) {
                    failures.add(t);
                }
            }));
        }
        for (Thread t : threads) t.join(30_000);
        check(failures.isEmpty(), "uploads failed: " + failures);
        for (int i = 0; i < clients; i++) expect(sha(served.resolve("f" + i)), sha(local.resolve("f" + i)));
    }

    /**
     * A partial upload older than the retention time is removed when the server starts; a newer one is kept
     * for resume. (".portus-staging" is FileServer.STAGING_DIRECTORY.)
     */
    void staleUploadsAreClearedAtStartAndFreshOnesKept() throws Exception {
        server.close();
        Path staging = Files.createDirectories(served.resolve(".portus-staging"));
        Path old = Files.writeString(staging.resolve("old.part"), "abandoned");
        Files.setLastModifiedTime(old, java.nio.file.attribute.FileTime.fromMillis(
                System.currentTimeMillis() - FAST.partialRetentionMs() - 60_000));
        Path fresh = Files.writeString(staging.resolve("fresh.part"), "may still be resumed");
        Files.writeString(served.resolve("keep.txt"), "keep");
        startServer(FAST);
        check(!Files.exists(old), "an abandoned partial upload was kept");
        expect(Files.readString(fresh), "may still be resumed");
        expect(Files.readString(served.resolve("keep.txt")), "keep");
    }

    void canBeStartedAgainOnTheSamePort() throws Exception {
        Files.writeString(served.resolve("a.txt"), "a");
        int port = server.port();
        server.close();
        long end = System.nanoTime() + 5_000_000_000L;
        while (true) { // the old listener's close may still be finishing
            try {
                startServer(FAST, port);
                break;
            } catch (java.net.BindException inUse) {
                if (System.nanoTime() > end) throw inUse;
                Thread.sleep(50);
            }
        }
        expect(server.port(), port);
        try (Client c = client()) {
            expect(c.listAll(SHARE).stream().map(FileEntry::name).toList(), List.of("a.txt"));
        }
    }

    /** What a failure says is shown to people; it is never "null". */
    void failureTextIsNeverNull() {
        expect(portus.protocol.Failures.describe(new java.nio.channels.UnresolvedAddressException()), "the host name could not be resolved");
        expect(portus.protocol.Failures.describe(new java.net.UnknownHostException()), "the host name could not be resolved");
        expect(portus.protocol.Failures.describe(new java.nio.channels.ClosedChannelException()), "the connection was closed");
        expect(portus.protocol.Failures.describe(new EOFException()), "the connection ended before the message was complete");
        expect(portus.protocol.Failures.describe(new IOException(new java.net.ConnectException("Connection refused: getsockopt"))),
                "nothing is listening there: the server isn't running, its sharing is off, or the port is wrong");
        expect(portus.protocol.Failures.describe(new java.net.ConnectException("Connection timed out")), "Connection timed out");
        check(!portus.protocol.Failures.describe(new IllegalStateException()).contains("null"), "a bare exception should not print null");
    }

    // ------------------------------------------------------------------ the frame tap (the inspector's view)

    /**
     * The tap is checked against the connection itself: the client runs over streams that keep
     * a copy of every byte, and what the tap was shown has to be those bytes, frame for frame.
     */
    void theFrameTapShowsWhatTheConnectionCarriedAndNoFileContent() throws Exception {
        byte[] data = random(100_000, 7);
        Files.write(local.resolve("f"), data);
        ByteArrayOutputStream sentBytes = new ByteArrayOutputStream(), receivedBytes = new ByteArrayOutputStream();
        List<String> order = new ArrayList<>();
        List<byte[]> sent = new ArrayList<>(), received = new ArrayList<>(); // each: the frame as the tap described it
        FrameTap tap = (direction, type, length, payload) -> {
            order.add((direction == FrameTap.Direction.SENT ? ">" : "<") + type);
            if (type == FrameType.DATA && payload != null) throw new Failure("the tap was given file content");
            byte[] described = Frames.encode(type, payload == null ? new byte[length] : payload.clone());
            (direction == FrameTap.Direction.SENT ? sent : received).add(described);
            if (payload != null) Arrays.fill(payload, (byte) 0x5A); // a tap that scribbles on what it is given
        };
        try (javax.net.ssl.SSLSocket socket = TestKeys.handshake(server.port(), TestKeys.ALICE)) {
            InputStream rawIn = socket.getInputStream();
            java.io.OutputStream rawOut = socket.getOutputStream();
            InputStream in = new InputStream() {
                public int read() throws IOException {
                    int b = rawIn.read();
                    if (b >= 0) receivedBytes.write(b);
                    return b;
                }

                public int read(byte[] into, int offset, int length) throws IOException {
                    int n = rawIn.read(into, offset, length);
                    if (n > 0) receivedBytes.write(into, offset, n);
                    return n;
                }
            };
            java.io.OutputStream out = new java.io.OutputStream() {
                public void write(int b) throws IOException {
                    rawOut.write(b);
                    sentBytes.write(b);
                }

                public void write(byte[] from, int offset, int length) throws IOException {
                    rawOut.write(from, offset, length);
                    sentBytes.write(from, offset, length);
                }

                public void flush() throws IOException {
                    rawOut.flush();
                }
            };
            try (Client c = new Client(in, out, socket, tap)) {
                c.upload(SHARE, "f", local.resolve("f"), false, false);
                expect(c.listAll(SHARE).stream().map(FileEntry::name).toList(), List.of("f"));
                c.download(SHARE, "f", local.resolve("back"), false);
                expectRefused(ErrorCode.NOT_FOUND, () -> c.delete(SHARE, "nope"));
            }
        }
        expect(order, List.of(">HELLO", "<HELLO_OK",
                ">UPLOAD", "<UPLOAD_OK", ">DATA", ">DATA", ">END", "<OK",
                ">LIST", "<LIST_PAGE",
                ">DOWNLOAD", "<DOWNLOAD_OK", "<DATA", "<DATA", "<END",
                ">DELETE", "<ERROR"));
        // Scribbling on its copies changed nothing: the file went up and came back whole.
        expect(sha(served.resolve("f")), sha(local.resolve("f")));
        expect(sha(local.resolve("back")), sha(local.resolve("f")));
        // Frame for frame, what the tap described is what the streams carried, file content apart.
        for (boolean isSent : new boolean[]{true, false}) {
            byte[] wire = (isSent ? sentBytes : receivedBytes).toByteArray();
            int at = 0;
            for (byte[] described : isSent ? sent : received) {
                check(at + described.length <= wire.length, "the tap described more than the connection carried");
                byte[] carried = Arrays.copyOfRange(wire, at, at + described.length);
                if (carried[0] == (byte) FrameType.DATA.code) {
                    expect(HexFormat.of().formatHex(carried, 0, 5), HexFormat.of().formatHex(described, 0, 5));
                    check(Arrays.equals(Arrays.copyOfRange(described, 5, described.length), new byte[described.length - 5]),
                            "a DATA frame reached the tap with content");
                } else {
                    expect(HexFormat.of().formatHex(carried), HexFormat.of().formatHex(described));
                }
                at += described.length;
            }
            expect(at, wire.length); // and nothing crossed that the tap was not shown
        }
    }

    void aFrameTapThatThrowsDoesNotBreakTheConnection() throws Exception {
        int[] calls = {0};
        FrameTap broken = (direction, type, length, payload) -> {
            calls[0]++;
            throw new IllegalStateException("the inspector fell over");
        };
        portus.protocol.tls.KnownServers known =
                new portus.protocol.tls.KnownServers(Files.createTempFile(root, "known", ".txt"));
        Files.writeString(local.resolve("f"), "content");
        try (Client c = portus.protocol.tls.TlsClient.connect("127.0.0.1", server.port(), TestKeys.ALICE, known,
                (host, port, fingerprint) -> true, 8_000, broken)) {
            c.ping();
            c.upload(SHARE, "f", local.resolve("f"), false, false);
            c.download(SHARE, "f", local.resolve("back"), false);
        }
        expect(Files.readString(local.resolve("back")), "content");
        check(calls[0] >= 12, "the tap was called only " + calls[0] + " times");
    }

    // ------------------------------------------------------------------ the client against a hostile server

    void clientRefusesMoreDataThanAnnounced() throws Exception {
        try (FakeServer fake = new FakeServer(
                Frames.encode(FrameType.DOWNLOAD_OK, new DownloadOk(10, 0).encode()),
                Frames.encode(FrameType.DATA, new byte[10]),
                Frames.encode(FrameType.DATA, new byte[65_536]),   // 65,536 bytes nobody announced
                Frames.encode(FrameType.DATA, new byte[65_536]))) {
            try (Client c = plainClient(fake.address())) {
                try {
                    c.download(SHARE, "f", local.resolve("f"), false);
                    throw new Failure("accepted more than the announced size");
                } catch (IOException e) {
                    check(e.getMessage().contains("more bytes than it announced"), "unexpected: " + e);
                }
                check(c.isClosed(), "the connection should be closed after a protocol failure");
            }
            check(!Files.exists(local.resolve("f")), "a file appeared");
            expect(Files.size(local.resolve(".f.portus-part")), 10L); // never more than was announced
        }
    }

    void clientDoesNotAcceptATruncatedOrCorruptedDownload() throws Exception {
        byte[] content = "hello\n".getBytes();
        try (FakeServer truncated = new FakeServer(
                Frames.encode(FrameType.DOWNLOAD_OK, new DownloadOk(6, 0).encode()),
                Frames.encode(FrameType.DATA, "hel".getBytes()))) { // then the connection just ends
            try (Client c = plainClient(truncated.address())) {
                c.download(SHARE, "f", local.resolve("f"), false);
                throw new Failure("a download cut short was accepted");
            } catch (EOFException expected) {
                // the announced size tells it from a complete file
            }
            check(!Files.exists(local.resolve("f")), "a truncated file took its final name");
        }
        try (FakeServer wrongDigest = new FakeServer(
                Frames.encode(FrameType.DOWNLOAD_OK, new DownloadOk(6, 0).encode()),
                Frames.encode(FrameType.DATA, content),
                Frames.encode(FrameType.END, new byte[32]))) {
            try (Client c = plainClient(wrongDigest.address())) {
                c.download(SHARE, "g", local.resolve("g"), false);
                throw new Failure("content that fails its digest was accepted");
            } catch (IOException e) {
                check(e.getMessage().contains("SHA-256"), "unexpected: " + e);
            }
            check(!Files.exists(local.resolve("g")) && !Files.exists(local.resolve(".g.portus-part")), "something was kept");
        }
        try (FakeServer unknownCode = new FakeServer(Frames.encode(FrameType.ERROR, h("7777 00")))) {
            try (Client c = plainClient(unknownCode.address())) {
                try {
                    c.delete(SHARE, "f");
                    throw new Failure("an unknown error code was taken for success");
                } catch (RequestFailedException e) {
                    expect(e.code, 0x7777);
                    expect(e.error, null);
                    expect(e.fatal, false);
                }
                check(!c.isClosed(), "a non-fatal error must leave the connection open");
            }
        }
    }

    // ---------------------------------------------------------------- helpers

    private record Frame(FrameType type, byte[] payload) {
    }

    /** A raw connection to the server under test: the test writes and reads the bytes itself. */
    private final class Wire implements AutoCloseable {
        private final Socket socket;
        private final InputStream in;

        Wire() throws IOException {
            socket = TestKeys.handshake(server.port(), TestKeys.ALICE); // everything below is inside TLS
            in = socket.getInputStream();
        }

        Wire hello() throws IOException {
            send(FrameType.HELLO, new Hello(1, 1).encode());
            read(FrameType.HELLO_OK);
            return this;
        }

        void send(FrameType type, byte[] payload) throws IOException {
            sendRaw(Frames.encode(type, payload));
        }

        void sendRaw(byte[] bytes) throws IOException {
            socket.getOutputStream().write(bytes);
            socket.getOutputStream().flush();
        }

        byte[] readFrameBytes() throws IOException {
            byte[] header = in.readNBytes(5);
            if (header.length < 5) throw new EOFException("the server closed (" + header.length + " bytes of a header)");
            int length = ByteBuffer.wrap(header, 1, 4).getInt();
            byte[] payload = in.readNBytes(length);
            if (payload.length < length) throw new EOFException("the server closed inside a frame");
            byte[] frame = Arrays.copyOf(header, 5 + length);
            System.arraycopy(payload, 0, frame, 5, length);
            return frame;
        }

        Frame readFrame() throws IOException {
            byte[] frame = readFrameBytes();
            FrameType type = FrameType.lookup(frame[0] & 0xFF);
            if (type == null || !type.sentByServer()) throw new Failure("the server sent frame type " + (frame[0] & 0xFF));
            return new Frame(type, Arrays.copyOfRange(frame, 5, frame.length));
        }

        byte[] read(FrameType expected) throws IOException {
            Frame frame = readFrame();
            if (frame.type != expected) {
                throw new Failure("expected " + expected + " but got " + frame.type + " " + hex(frame.payload));
            }
            return frame.payload;
        }

        void expectError(ErrorCode error, boolean fatal) throws IOException {
            ErrorMessage message = ErrorMessage.parse(read(FrameType.ERROR));
            expect(ErrorCode.lookup(message.code()), error);
            expect(message.fatal(), fatal);
        }

        void expectClosed() throws IOException {
            try {
                int next = in.read();
                if (next >= 0) throw new Failure("the server sent more instead of closing");
            } catch (SocketTimeoutException e) {
                throw new Failure("the server kept the connection open");
            } catch (IOException closedAbruptly) {
                // closed
            }
        }

        void expectClosedWithNothingSent() throws IOException {
            try {
                byte[] sent = in.readAllBytes();
                if (sent.length > 0) throw new Failure("the server answered a peer that isn't Portus: " + hex(sent));
            } catch (SocketTimeoutException e) {
                throw new Failure("the server kept the connection open");
            } catch (IOException closedAbruptly) {
                // closed
            }
        }

        @Override
        public void close() throws IOException {
            socket.close();
        }
    }

    /** Accepts one connection, answers HELLO, then sends the given frames after the first request. */
    private static final class FakeServer implements AutoCloseable {
        private final ServerSocket socket = new ServerSocket(0, 1, InetAddress.getLoopbackAddress());

        FakeServer(byte[]... frames) throws IOException {
            Thread.ofVirtual().start(() -> {
                try (Socket s = socket.accept()) {
                    s.getInputStream().readNBytes(13); // HELLO
                    s.getOutputStream().write(Frames.encode(FrameType.HELLO_OK, new HelloOk(1, 255, 300, 1L << 30).encode()));
                    byte[] header = s.getInputStream().readNBytes(5); // one request
                    s.getInputStream().readNBytes(ByteBuffer.wrap(header, 1, 4).getInt());
                    for (byte[] frame : frames) s.getOutputStream().write(frame);
                    s.getOutputStream().flush();
                    s.shutdownOutput();
                    s.getInputStream().readAllBytes(); // until the client is done with us
                } catch (IOException ignored) {
                }
            });
        }

        InetSocketAddress address() {
            return new InetSocketAddress(InetAddress.getLoopbackAddress(), socket.getLocalPort());
        }

        @Override
        public void close() throws IOException {
            socket.close();
        }
    }

    /** A client over a plain socket. Only tests do this: for a server that isn't one of ours. */
    private static Client plainClient(InetSocketAddress address) throws IOException {
        Socket socket = new Socket();
        socket.connect(address, 2000);
        socket.setSoTimeout(2000);
        try {
            return new Client(socket.getInputStream(), socket.getOutputStream(), socket);
        } catch (IOException e) {
            socket.close();
            throw e;
        }
    }

    private Client client() throws IOException {
        return TestKeys.connect(server.port(), TestKeys.ALICE);
    }

    private interface Request {
        void run() throws IOException;
    }

    private static void expectRefused(ErrorCode error, Request request) throws IOException {
        try {
            request.run();
        } catch (RequestFailedException e) {
            expect(e.error, error);
            return;
        }
        throw new Failure("expected " + error + " but the request succeeded");
    }

    private interface Condition {
        boolean holds() throws Exception;
    }

    /** The log of the server under test, for failure messages. */
    private static List<String> LAST_LOG;

    private static void waitFor(Condition condition, String what) throws Exception {
        long end = System.nanoTime() + 8_000_000_000L;
        while (System.nanoTime() < end) {
            if (condition.holds()) return;
            Thread.sleep(20);
        }
        throw new Failure("timed out waiting for " + what + (LAST_LOG == null ? "" : "; server log: " + LAST_LOG));
    }

    private static byte[] h(String hex) {
        return HexFormat.of().parseHex(hex.replace(" ", ""));
    }

    private static String hex(byte[] bytes) {
        return HexFormat.ofDelimiter(" ").formatHex(bytes);
    }

    private static byte[] random(int size, long seed) {
        byte[] data = new byte[size];
        new Random(seed).nextBytes(data);
        return data;
    }

    private static byte[] sha(byte[] data) throws Exception {
        return MessageDigest.getInstance("SHA-256").digest(data);
    }

    private static String sha(Path file) throws Exception {
        return hex(sha(Files.readAllBytes(file)));
    }

    private void setUp() throws IOException {
        root = Files.createTempDirectory("portus-protocol-test");
        served = Files.createDirectory(root.resolve("served"));
        readOnly = Files.createDirectory(root.resolve("library"));
        local = Files.createDirectory(root.resolve("local"));
        startServer(FAST);
    }

    private void startServer(FileServer.Limits limits) throws IOException {
        startServer(limits, 0);
    }

    private void startServer(FileServer.Limits limits, int port) throws IOException {
        server = TestKeys.serveToAll(List.of(
                new FileServer.Share(SHARE, served, true, 0),
                new FileServer.Share("library", readOnly, false, 0)),
                new InetSocketAddress(InetAddress.getLoopbackAddress(), port), limits, log::add,
                TestKeys.SERVER, TestKeys.authorizeAliceAndBob(root.resolve("authorized_keys")), System::currentTimeMillis);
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
        TestRun.run(ProtocolTest.class, args);
    }
}
