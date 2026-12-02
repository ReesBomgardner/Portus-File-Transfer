package portus;

import portus.protocol.FrameType;
import portus.protocol.Frames;
import portus.protocol.Messages.*;
import portus.protocol.Client;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Random;
import java.util.Set;
import java.util.TreeSet;

/**
 * Fuzz target for the client reading what a server sends: the other half of "a client cannot
 * assume an honest server". {@code make fuzz JAZZER=... TARGET=ClientReplyFuzzer}.
 *
 * <p>The input's first byte picks the request the client makes (and whether it resumes a
 * partial download, and whether a valid HELLO_OK comes first); the rest is everything the
 * server ever says. Whatever those bytes are:
 * <ul>
 * <li>the client fails only with an {@link IOException}: no other exception, no error;</li>
 * <li>a download writes nothing but its target and the two hidden files beside it;</li>
 * <li>a download that reports success left exactly the announced number of bytes, and, when
 *     it was not resuming, exactly the DATA the server sent, with the digest the server sent;
 *     its hidden files are gone;</li>
 * <li>a download that fails does not leave a file under the target's name.</li>
 * </ul>
 * Run with no arguments it plays seeds and seeded mutations of them: a smoke test for
 * {@code make test}, not fuzzing.
 */
public final class ClientReplyFuzzer {
    private static final byte[] HELLO_OK = Frames.encode(FrameType.HELLO_OK, new HelloOk(1, 255, 300, 1L << 30).encode());
    private static Path directory;

    public static void fuzzerTestOneInput(byte[] data) {
        if (data.length == 0) return;
        int choice = data[0] & 0xFF;
        boolean greeted = (choice & 0x80) != 0, resume = (choice & 0x08) != 0;
        ByteArrayOutputStream stream = new ByteArrayOutputStream();
        if (greeted) stream.writeBytes(HELLO_OK);
        stream.write(data, 1, data.length - 1);
        byte[] fromServer = stream.toByteArray();
        try {
            if (directory == null) directory = Files.createTempDirectory("portus-client-fuzz");
            try (var old = Files.list(directory)) {
                for (Path path : old.toList()) Files.delete(path);
            }
            Path target = directory.resolve("target"), source = directory.resolve("source");
            Path partial = directory.resolve(".target.portus-part"), record = directory.resolve(".target.portus-part.meta");
            if (resume) {
                Files.write(partial, new byte[100]);
                Files.writeString(record, "6000 1700000000000");
            }
            boolean succeeded = false;
            Client.Downloaded downloaded = null;
            try (Client client = new Client(new ByteArrayInputStream(fromServer), OutputStream.nullOutputStream(), () -> { })) {
                switch (choice & 0x07) {
                    case 0 -> client.ping();
                    case 1 -> client.listShares();
                    case 2 -> client.listAll("files");
                    case 3 -> client.list("files", "a", 10);
                    case 4 -> client.delete("files", "a");
                    case 5 -> client.rename("files", "a", "b", true);
                    case 6 -> {
                        Files.write(source, new byte[3000]);
                        client.upload("files", "a", source, true, resume);
                    }
                    default -> downloaded = client.download("files", "a", target, resume);
                }
                succeeded = true;
                if (!client.isClosed()) client.ping(); // and the connection is still usable, or fails cleanly
            } catch (IOException expected) {
                // Refusing is the right answer to almost every input.
            }
            Files.deleteIfExists(source);
            Set<String> left = new TreeSet<>();
            try (var now = Files.list(directory)) {
                now.forEach(p -> left.add(p.getFileName().toString()));
            }
            if (!Set.of("target", ".target.portus-part", ".target.portus-part.meta").containsAll(left)) {
                throw new AssertionError("the client wrote " + left);
            }
            if ((choice & 0x07) != 7) return;
            if (downloaded == null) {
                if (left.contains("target")) throw new AssertionError("a download that failed left a file under the target's name");
                return;
            }
            if (!left.equals(Set.of("target"))) throw new AssertionError("a finished download left " + left);
            byte[] kept = Files.readAllBytes(target);
            if (kept.length != downloaded.size()) {
                throw new AssertionError("a download of " + downloaded.size() + " bytes left " + kept.length);
            }
            if (!resume) checkAgainstStream(fromServer, greeted, kept);
        } catch (IOException e) {
            throw new IllegalStateException("the harness failed", e);
        }
    }

    /** What the stream itself says the file is: the DATA after DOWNLOAD_OK, and the digest in END. */
    private static void checkAgainstStream(byte[] fromServer, boolean greeted, byte[] kept) throws IOException {
        ByteArrayInputStream in = new ByteArrayInputStream(fromServer);
        if (greeted) Frames.readPayload(in, Frames.readHeader(in));
        else throw new AssertionError("a download succeeded without a HELLO_OK");
        Frames.readPayload(in, Frames.readHeader(in)); // DOWNLOAD_OK
        ByteArrayOutputStream sent = new ByteArrayOutputStream();
        while (true) {
            Frames.Header header = Frames.readHeader(in);
            byte[] payload = Frames.readPayload(in, header);
            if (header.type() == FrameType.DATA) {
                sent.writeBytes(payload);
            } else {
                if (!Arrays.equals(sent.toByteArray(), kept)) throw new AssertionError("the file kept is not the data the server sent");
                if (!Arrays.equals(payload, sha256(kept))) throw new AssertionError("a file was kept whose SHA-256 is not the one the server sent");
                return;
            }
        }
    }

    private static byte[] sha256(byte[] bytes) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(bytes);
        } catch (java.security.NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    // ------------------------------------------------------------------ smoke run and seeds

    private static byte[] input(int choice, byte[]... frames) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.write(choice);
        for (byte[] frame : frames) out.writeBytes(frame);
        return out.toByteArray();
    }

    static List<byte[]> seeds() {
        byte[] hello = "hello\n".getBytes(), pong = Frames.encode(FrameType.PONG, new byte[0]), ok = Frames.encode(FrameType.OK, new byte[0]);
        byte[] notFound = Frames.encode(FrameType.ERROR, new ErrorMessage(0x0102, false).encode());
        List<byte[]> seeds = new ArrayList<>();
        seeds.add(input(0x80, pong, pong));
        seeds.add(input(0x81, Frames.encode(FrameType.SHARES, new Shares(List.of(new ShareEntry("files", 2, 1000, 10))).encode()), pong));
        seeds.add(input(0x82, Frames.encode(FrameType.LIST_PAGE, new ListPage(true, List.of(new FileEntry("a", 6, 0))).encode()),
                Frames.encode(FrameType.LIST_PAGE, new ListPage(false, List.of(new FileEntry("b", 7, 0))).encode()), pong));
        seeds.add(input(0x83, Frames.encode(FrameType.LIST_PAGE, new ListPage(false, List.of(new FileEntry("b", 7, 0), new FileEntry("d", true, 0, 0))).encode()), pong));
        seeds.add(input(0x84, ok, pong));
        seeds.add(input(0x85, notFound, pong));
        seeds.add(input(0x86, Frames.encode(FrameType.UPLOAD_OK, new UploadOk(0).encode()), ok, pong));
        seeds.add(input(0x8e, Frames.encode(FrameType.UPLOAD_OK, new UploadOk(1000).encode()), ok, pong));
        seeds.add(input(0x87, Frames.encode(FrameType.DOWNLOAD_OK, new DownloadOk(6, 1_700_000_000_000L).encode()),
                Frames.encode(FrameType.DATA, hello), Frames.encode(FrameType.END, new End(sha256(hello)).encode()), pong));
        seeds.add(input(0x87, Frames.encode(FrameType.DOWNLOAD_OK, new DownloadOk(6, 1_700_000_000_000L).encode()),
                Frames.encode(FrameType.DATA, "hel".getBytes()), Frames.encode(FrameType.DATA, "lo\n".getBytes()),
                Frames.encode(FrameType.END, new End(sha256(hello)).encode())));
        seeds.add(input(0x87, Frames.encode(FrameType.DOWNLOAD_OK, new DownloadOk(0, 0).encode()), Frames.encode(FrameType.END, new End(sha256(new byte[0])).encode())));
        seeds.add(input(0x8f, Frames.encode(FrameType.DOWNLOAD_OK, new DownloadOk(6000, 1_700_000_000_000L).encode()),
                Frames.encode(FrameType.DATA, new byte[5900]), Frames.encode(FrameType.END, new End(sha256(new byte[6000])).encode())));
        seeds.add(input(0x8f, Frames.encode(FrameType.DOWNLOAD_OK, new DownloadOk(50, 5).encode()), // changed since: restart
                Frames.encode(FrameType.END, new End(new byte[32]).encode()),
                Frames.encode(FrameType.DOWNLOAD_OK, new DownloadOk(6, 5).encode()),
                Frames.encode(FrameType.DATA, hello), Frames.encode(FrameType.END, new End(sha256(hello)).encode())));
        seeds.add(input(0x8f, Frames.encode(FrameType.ERROR, new ErrorMessage(0x0106, false).encode()),
                Frames.encode(FrameType.DOWNLOAD_OK, new DownloadOk(6, 5).encode()),
                Frames.encode(FrameType.DATA, hello), Frames.encode(FrameType.END, new End(sha256(hello)).encode())));
        seeds.add(input(0x07, pong));
        return seeds;
    }

    /** {@code ClientReplyFuzzer [count] [seed]}, or {@code --write-seeds DIR} for a Jazzer corpus. */
    public static void main(String[] args) throws IOException {
        List<byte[]> seeds = seeds();
        if (args.length == 2 && args[0].equals("--write-seeds")) {
            Path out = Files.createDirectories(Path.of(args[1]));
            for (int i = 0; i < seeds.size(); i++) Files.write(out.resolve("seed-" + i), seeds.get(i));
            return;
        }
        int count = args.length > 0 ? Integer.parseInt(args[0]) : 30_000;
        Random random = new Random(args.length > 1 ? Long.parseLong(args[1]) : 1);
        int played = 0, finished = 0;
        byte[] input = null;
        try {
            for (byte[] seed : seeds) {
                fuzzerTestOneInput(input = seed);
                played++;
            }
            for (int i = 0; i < count; i++) {
                input = seeds.get(random.nextInt(seeds.size())).clone();
                switch (random.nextInt(5)) {
                    case 0 -> input = Arrays.copyOf(input, random.nextInt(input.length + 1));
                    case 1 -> {
                        byte[] other = seeds.get(random.nextInt(seeds.size()));
                        int cut = 1 + random.nextInt(input.length);
                        byte[] joined = Arrays.copyOf(input, cut + other.length - 1);
                        System.arraycopy(other, 1, joined, cut, other.length - 1);
                        input = joined;
                    }
                    case 2 -> random.nextBytes(input = new byte[random.nextInt(80)]);
                    default -> {
                    }
                }
                for (int flips = random.nextInt(3); flips > 0 && input.length > 0; flips--) {
                    input[random.nextInt(input.length)] ^= (byte) (1 << random.nextInt(8));
                }
                fuzzerTestOneInput(input);
                played++;
            }
        } catch (Throwable finding) {
            System.out.println("  FAIL after " + played + " inputs: " + finding + "\n  input: " + java.util.HexFormat.of().formatHex(input));
            System.exit(1);
        }
        System.out.println("  client reading a server: " + played + " inputs, no finding");
    }
}
