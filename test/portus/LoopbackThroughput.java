package portus;

import portus.protocol.Client;
import portus.server.FileServer;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.List;
import java.util.Random;

/**
 * How fast Portus itself is, with no network in the way: one server and one client in this JVM,
 * over 127.0.0.1 and TLS 1.3, moving one random file down and back up three times. Not a test;
 * the figure in docs/testing.md comes from it.
 *
 * <pre>java -cp build/test:build/protocol:build/server portus.LoopbackThroughput [MiB, default 512]</pre>
 */
public final class LoopbackThroughput {
    private LoopbackThroughput() {
    }

    public static void main(String[] args) throws Exception {
        long mib = args.length > 0 ? Long.parseLong(args[0]) : 512;
        long bytes = mib << 20;
        Path root = Files.createTempDirectory("portus-loopback");
        try {
            Path served = Files.createDirectory(root.resolve("served"));
            Path local = Files.createDirectory(root.resolve("local"));
            byte[] chunk = new byte[1 << 20];
            new Random(1).nextBytes(chunk);
            try (var out = Files.newOutputStream(served.resolve("file.bin"))) {
                for (long i = 0; i < mib; i++) out.write(chunk);
            }
            List<String> log = Collections.synchronizedList(new ArrayList<>());
            FileServer server = TestKeys.serveToAll(List.of(new FileServer.Share("files", served, true, 0, false)),
                    new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), FileServer.Limits.defaults(), log::add,
                    TestKeys.SERVER, TestKeys.authorizeAliceAndBob(root.resolve("authorized_keys")), System::currentTimeMillis);
            server.start();
            try (Client client = TestKeys.connect(server.port(), TestKeys.ALICE)) {
                for (int run = 1; run <= 3; run++) {
                    Files.deleteIfExists(local.resolve("file.bin"));
                    long start = System.nanoTime();
                    client.download("files", "file.bin", local.resolve("file.bin"), false);
                    report("download", run, bytes, start);
                    start = System.nanoTime();
                    client.upload("files", "up" + run + ".bin", local.resolve("file.bin"), false, false);
                    report("upload  ", run, bytes, start);
                }
            } finally {
                server.close();
            }
        } finally {
            deleteTree(root);
        }
    }

    private static void report(String what, int run, long bytes, long startNanos) {
        double seconds = (System.nanoTime() - startNanos) / 1e9;
        System.out.printf("%s %d: %d MiB in %.2f s, %.0f MB/s%n", what, run, bytes >> 20, seconds, bytes / seconds / 1e6);
    }

    private static void deleteTree(Path root) throws IOException {
        try (var paths = Files.walk(root)) {
            for (Path p : paths.sorted(Comparator.reverseOrder()).toList()) Files.deleteIfExists(p);
        }
    }
}
