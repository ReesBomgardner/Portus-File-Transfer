package portus;

import portus.TestRun.Failure;
import portus.TestRun.Skipped;
import portus.protocol.tls.Identity;
import portus.protocol.FrameType;
import portus.protocol.Frames;
import portus.protocol.Messages;
import portus.protocol.Messages.*;
import portus.protocol.Names;
import portus.protocol.RequestFailedException;
import portus.protocol.Client;
import portus.protocol.ErrorCode;
import portus.server.AuditLog;
import portus.server.Policy;
import portus.server.FileServer;

import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.TreeMap;
import java.util.concurrent.ConcurrentLinkedQueue;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.atomic.AtomicReference;

import static portus.TestRun.check;
import static portus.TestRun.expect;

/**
 * Authorization, quotas and the audit log (ADR-0003; docs/protocol.md, section 7), against a
 * real server inside TLS with two users, alice and bob. Run by {@code make test}.
 */
public final class AuthorizationTest {
    private static final FileServer.Limits FAST = new FileServer.Limits(
            600, 600, 30, 600, 1, 120_000, 8, 64L * 1024 * 1024, 255, 60 * 60_000L, 2_000, 32, 64, 200, 0);
    private static final int S = 100_000;

    private Path root, local, authorizedKeys, auditFile;
    private final AtomicReference<Policy> policy = new AtomicReference<>();
    private FileServer server;
    private AuditLog audit;
    private final List<String> log = new CopyOnWriteArrayList<>();

    /** alice-files (alice, 300 kB), bob-files (bob), team (alice rw, bob ro, 200 kB), public (everyone ro), pool (everyone rw, 500 kB). */
    private Policy standardPolicy() {
        return Policy.builder()
                .share("alice-files", root.resolve("alice"), 300_000).grant("alice", "alice-files", true)
                .share("bob-files", root.resolve("bob"), 0).grant("bob", "bob-files", true)
                .share("team", root.resolve("team"), 200_000).grant("alice", "team", true).grant("bob", "team", false)
                .share("public", root.resolve("public"), 0).grant(Policy.EVERYONE, "public", false)
                .share("pool", root.resolve("pool"), 5L * S).grant(Policy.EVERYONE, "pool", true)
                .build();
    }

    // ------------------------------------------------------------------ who may use what

    void eachUserSeesOnlyTheSharesGrantedToThem() throws Exception {
        Files.writeString(root.resolve("alice/diary.txt"), "alice's");
        Files.writeString(root.resolve("public/readme.txt"), "for all");
        Files.writeString(local.resolve("f"), "x");
        try (Client alice = connect(TestKeys.ALICE); Client bob = connect(TestKeys.BOB)) {
            expect(alice.listShares().stream().map(s -> s.name() + ":" + s.access()).toList(),
                    List.of("alice-files:2", "pool:2", "public:1", "team:2"));
            expect(bob.listShares().stream().map(s -> s.name() + ":" + s.access()).toList(),
                    List.of("bob-files:2", "pool:2", "public:1", "team:1"));

            // bob reaches for alice's folder every way the protocol offers.
            for (String share : List.of("alice-files", "ALICE-FILES", "alice-files/", "bob-files/../alice-files", "../alice")) {
                expectRefused(ErrorCode.ACCESS_DENIED, () -> bob.list(share, "", 0));
                expectRefused(ErrorCode.ACCESS_DENIED, () -> bob.download(share, "diary.txt", local.resolve("stolen"), false));
                expectRefused(ErrorCode.ACCESS_DENIED, () -> bob.upload(share, "planted", local.resolve("f"), true, false));
                expectRefused(ErrorCode.ACCESS_DENIED, () -> bob.delete(share, "diary.txt"));
                expectRefused(ErrorCode.ACCESS_DENIED, () -> bob.rename(share, "diary.txt", "gone", true));
            }
            for (String name : List.of("../alice/diary.txt", "..", "/" + root.resolve("alice/diary.txt"))) {
                expectRefused(ErrorCode.INVALID_NAME, () -> bob.download("bob-files", name, local.resolve("stolen"), false));
                expectRefused(ErrorCode.INVALID_NAME, () -> bob.rename("bob-files", "x", name, true));
            }
            check(!Files.exists(local.resolve("stolen")), "bob received something from alice's share");
            expect(Files.readString(root.resolve("alice/diary.txt")), "alice's");
            try (var files = Files.list(root.resolve("alice"))) {
                expect(files.filter(Files::isRegularFile).count(), 1L);
            }
            // What each is granted still works.
            alice.download("alice-files", "diary.txt", local.resolve("mine"), false);
            bob.download("public", "readme.txt", local.resolve("readme"), false);
            bob.upload("bob-files", "f", local.resolve("f"), false, false);
            expectRefused(ErrorCode.ACCESS_DENIED, () -> alice.list("bob-files", "", 0));
        }
    }

    void aMissingShareAndAForbiddenShareAnswerWithTheSameBytes() throws Exception {
        Files.writeString(root.resolve("alice/diary.txt"), "alice's");
        byte[] denied = h("12 00000003 0100 00"); // ERROR ACCESS_DENIED, not fatal
        try (Wire bob = new Wire(TestKeys.BOB).hello()) {
            for (String name : List.of("diary.txt", "no-such-file", "../x", "")) {
                List<byte[]> answers = new ArrayList<>();
                for (String share : List.of("alice-files", "no-such-share", "x".repeat(65), "a/b")) {
                    if (!name.isEmpty()) {
                        bob.send(FrameType.DOWNLOAD, new Download(share, name, 0).encode());
                        answers.add(bob.readFrameBytes());
                        bob.send(FrameType.DELETE, new Delete(share, name).encode());
                        answers.add(bob.readFrameBytes());
                        bob.send(FrameType.RENAME, new Rename(share, name, "other", 1).encode());
                        answers.add(bob.readFrameBytes());
                        bob.send(FrameType.UPLOAD, new Upload(share, name, 5, 3).encode());
                        answers.add(bob.readFrameBytes());
                    }
                    bob.send(FrameType.LIST, new ListRequest(share, name, 0).encode());
                    answers.add(bob.readFrameBytes());
                }
                for (byte[] answer : answers) expect(hex(answer), hex(denied));
            }
        }
    }

    void aReadOnlyGrantAllowsReadingOnly() throws Exception {
        Files.writeString(local.resolve("f"), "from alice");
        try (Client alice = connect(TestKeys.ALICE); Client bob = connect(TestKeys.BOB)) {
            alice.upload("team", "plan.txt", local.resolve("f"), false, false);
            expect(bob.listAll("team").get(0).name(), "plan.txt");
            bob.download("team", "plan.txt", local.resolve("got"), false);
            expect(Files.readString(local.resolve("got")), "from alice");
            expectRefused(ErrorCode.READ_ONLY, () -> bob.upload("team", "new", local.resolve("f"), false, false));
            expectRefused(ErrorCode.READ_ONLY, () -> bob.upload("team", "plan.txt", local.resolve("f"), true, true));
            expectRefused(ErrorCode.READ_ONLY, () -> bob.delete("team", "plan.txt"));
            expectRefused(ErrorCode.READ_ONLY, () -> bob.rename("team", "plan.txt", "x", true));
            expectRefused(ErrorCode.READ_ONLY, () -> alice.delete("public", "anything"));
            expect(Files.readString(root.resolve("team/plan.txt")), "from alice");
        }
    }

    void aChangedGrantAppliesToTheNextRequestOnAnOpenConnection() throws Exception {
        try (Client bob = connect(TestKeys.BOB)) {
            bob.list("team", "", 0);
            policy.set(Policy.builder().share("team", root.resolve("team"), 0).grant("alice", "team", true).build());
            expectRefused(ErrorCode.ACCESS_DENIED, () -> bob.list("team", "", 0));
            expect(bob.listShares().size(), 0);
            policy.set(standardPolicy());
            bob.list("team", "", 0);
        }
    }

    void readsItsPolicyFromAFileAndKeepsTheLastGoodOne() throws Exception {
        Path config = root.resolve("portus.conf");
        Files.writeString(config, """
                # comments and blank lines are skipped

                share alice-files data/alice home
                capacity alice-files 2M
                share team /srv/team
                grant alice alice-files rw
                grant alice team rw
                grant *     team ro
                """);
        List<String> problems = new ArrayList<>();
        Policy.FromFile source = new Policy.FromFile(config, problems::add);
        FileServer.Share home = source.get().lookup("alice", "alice-files");
        expect(home.root(), root.resolve("data/alice home")); // relative to the file; spaces allowed
        expect(home.capacity(), 2L * 1024 * 1024);
        expect(source.get().lookup("bob", "alice-files"), null);
        expect(source.get().lookup("bob", "team").writable(), false);
        expect(source.get().lookup("alice", "team").writable(), true);

        rewrite(config, "share team /srv/team\ngrant bob team rw\ngrant carol nowhere rw\n"); // a mistake on line 3
        expect(source.get().lookup("alice", "team").writable(), true); // the old policy still holds
        expect(source.get().lookup("bob", "team").writable(), false);
        check(problems.stream().anyMatch(p -> p.contains("NOT reloaded") && p.contains("line 3")), "no report: " + problems);
        rewrite(config, "share team /srv/team\ngrant bob team rw\n");
        expect(source.get().lookup("alice", "team"), null);
        expect(source.get().lookup("bob", "team").writable(), true);

        for (String bad : List.of("share a /x\nshare a /y\n", "share a /x\nshare b /x/inner\n", "grant bob a rw\n",
                "share a /x\ngrant bob a rwx\n", "share a /x\ncapacity a lots\n", "share .hidden /x\n",
                "share a /x\ngrant bob a ro\ngrant bob a rw\n", "serve a /x\n", "share a\n", "share a /x\ngrant b@d a ro\n")) {
            Files.writeString(config, bad);
            try {
                Policy.parse(config);
                throw new Failure("accepted a broken configuration: " + bad);
            } catch (IOException expected) {
                check(expected.getMessage().contains("line "), "no line number: " + expected.getMessage());
            }
        }
    }

    // ------------------------------------------------------------------ quotas

    void parallelUploadsNeverExceedTheCapacity() throws Exception {
        // 16 uploads of 100 kB at once, from two users, into a share that holds five of them.
        byte[] content = random(S, 1);
        Files.write(local.resolve("f"), content);
        int uploads = 16;
        CountDownLatch start = new CountDownLatch(1);
        ConcurrentLinkedQueue<String> outcomes = new ConcurrentLinkedQueue<>();
        List<Thread> threads = new ArrayList<>();
        for (int i = 0; i < uploads; i++) {
            int n = i;
            threads.add(Thread.ofVirtual().start(() -> {
                try (Client c = connect(n % 2 == 0 ? TestKeys.ALICE : TestKeys.BOB)) {
                    start.await();
                    c.upload("pool", "file-" + n, local.resolve("f"), false, false);
                    outcomes.add("OK");
                } catch (RequestFailedException e) {
                    outcomes.add(String.valueOf(e.error));
                } catch (Exception e) {
                    outcomes.add(e.toString());
                }
            }));
        }
        start.countDown();
        for (Thread t : threads) t.join();
        expect(outcomes.stream().filter("OK"::equals).count(), 5L);
        expect(outcomes.stream().filter("QUOTA_EXCEEDED"::equals).count(), 11L);
        long stored;
        try (var files = Files.list(root.resolve("pool"))) {
            stored = files.filter(Files::isRegularFile).mapToLong(p -> p.toFile().length()).sum();
        }
        expect(stored, 5L * S);
        try (Client c = connect(TestKeys.ALICE)) {
            ShareEntry pool = c.listShares().stream().filter(s -> s.name().equals("pool")).findFirst().orElseThrow();
            expect(pool.capacity(), 5L * S);
            expect(pool.used(), 5L * S);
            c.delete("pool", c.listAll("pool").get(0).name());
            c.upload("pool", "after-delete", local.resolve("f"), false, false); // room again
        }
    }

    void aReservationIsHeldWhileAnUploadIsOpenAndReleasedWhenItFails() throws Exception {
        Files.write(local.resolve("f"), random(S, 1));
        try (Client alice = connect(TestKeys.ALICE); Client bob = connect(TestKeys.BOB)) {
            for (int i = 0; i < 4; i++) alice.upload("pool", "full-" + i, local.resolve("f"), false, false);
            try (Wire w = new Wire(TestKeys.ALICE).hello()) {
                // Approved, nothing sent yet: the room is already taken.
                w.send(FrameType.UPLOAD, new Upload("pool", "slow", S, 0).encode());
                w.read(FrameType.UPLOAD_OK);
                expect(used(bob, "pool"), 5L * S);
                expectRefused(ErrorCode.QUOTA_EXCEEDED, () -> bob.upload("pool", "other", local.resolve("f"), false, false));
                // It ends with the wrong digest: discarded, and the room comes back.
                w.send(FrameType.DATA, new byte[65_536]);
                w.send(FrameType.DATA, new byte[S - 65_536]);
                w.send(FrameType.END, new byte[32]);
                w.expectError(ErrorCode.HASH_MISMATCH, false);
            }
            expect(used(bob, "pool"), 4L * S);
            bob.upload("pool", "other", local.resolve("f"), false, false);
            expectRefused(ErrorCode.QUOTA_EXCEEDED, () -> alice.upload("pool", "one-more", local.resolve("f"), false, false));
            // Replacing a file needs room only for what it adds: here nothing, in a full share.
            alice.upload("pool", "full-0", local.resolve("f"), true, false);
            expect(used(bob, "pool"), 5L * S);
        }
    }

    void replacingAFileNeedsRoomOnlyForTheDifference() throws Exception {
        Files.write(local.resolve("f"), random(S, 1));
        Files.write(local.resolve("small"), random(S / 2, 2));
        Files.write(local.resolve("big"), random(2 * S, 3));
        try (Client alice = connect(TestKeys.ALICE); Client bob = connect(TestKeys.BOB)) {
            for (int i = 0; i < 4; i++) alice.upload("pool", "full-" + i, local.resolve("f"), false, false);
            // 4 of 5 used. A replacement twice the size adds one: it fits, and fills the share.
            try (Wire w = new Wire(TestKeys.ALICE).hello()) {
                w.send(FrameType.UPLOAD, new Upload("pool", "full-0", 2L * S, Messages.FLAG_OVERWRITE).encode());
                w.read(FrameType.UPLOAD_OK);
                expect(used(bob, "pool"), 5L * S); // the old file, plus only the difference
                expectRefused(ErrorCode.QUOTA_EXCEEDED, () -> bob.upload("pool", "other", local.resolve("small"), false, false));
            } // abandoned: the old file stays and the difference stays reserved with the partial upload
            waitFor(() -> log.stream().anyMatch(l -> l.contains("kept for resume")), "the partial upload to be kept");
            expect(used(bob, "pool"), 5L * S);
            alice.upload("pool", "full-0", local.resolve("big"), true, false);
            expect(used(bob, "pool"), 5L * S);
            expect(Files.size(root.resolve("pool").resolve("full-0")), 2L * S);
            // Full. One more byte than the file replaced does not fit; a smaller file does.
            Files.write(local.resolve("bigger"), random(2 * S + 1, 4));
            expectRefused(ErrorCode.QUOTA_EXCEEDED, () -> alice.upload("pool", "full-0", local.resolve("bigger"), true, false));
            expect(Files.size(root.resolve("pool").resolve("full-0")), 2L * S);
            alice.upload("pool", "full-1", local.resolve("small"), true, false);
            expect(used(bob, "pool"), 5L * S - S / 2);
            // Without OVERWRITE nothing is replaced, so nothing is credited.
            expectRefused(ErrorCode.QUOTA_EXCEEDED, () -> alice.upload("pool", "new", local.resolve("f"), false, false));
        }
    }

    void aReplacementWhoseFileWasRenamedAwayIsRefusedWhenThereIsNoRoom() throws Exception {
        byte[] content = random(S, 1);
        Files.write(local.resolve("f"), content);
        try (Client alice = connect(TestKeys.ALICE); Client bob = connect(TestKeys.BOB)) {
            for (int i = 0; i < 5; i++) alice.upload("pool", "full-" + i, local.resolve("f"), false, false);
            try (Wire w = new Wire(TestKeys.ALICE).hello()) {
                w.send(FrameType.UPLOAD, new Upload("pool", "full-0", S, Messages.FLAG_OVERWRITE).encode());
                w.read(FrameType.UPLOAD_OK); // approved against full-0, in a full share
                bob.rename("pool", "full-0", "moved", false); // not refused or delayed by the upload
                w.send(FrameType.DATA, Arrays.copyOf(content, 65_536));
                w.send(FrameType.DATA, Arrays.copyOfRange(content, 65_536, S));
                w.send(FrameType.END, MessageDigest.getInstance("SHA-256").digest(content));
                w.expectError(ErrorCode.QUOTA_EXCEEDED, false); // nothing left to replace, and no room
                w.send(FrameType.PING, new byte[0]);
                w.read(FrameType.PONG); // the connection goes on
            }
            expect(used(bob, "pool"), 5L * S);
            long stored;
            try (var files = Files.list(root.resolve("pool"))) {
                stored = files.filter(Files::isRegularFile).mapToLong(p -> p.toFile().length()).sum();
            }
            expect(stored, 5L * S);
            // With room, the same upload after the same rename is simply stored.
            alice.delete("pool", "full-1");
            try (Wire w = new Wire(TestKeys.ALICE).hello()) {
                w.send(FrameType.UPLOAD, new Upload("pool", "moved", S, Messages.FLAG_OVERWRITE).encode());
                w.read(FrameType.UPLOAD_OK);
                bob.rename("pool", "moved", "moved-again", false);
                w.send(FrameType.DATA, Arrays.copyOf(content, 65_536));
                w.send(FrameType.DATA, Arrays.copyOfRange(content, 65_536, S));
                w.send(FrameType.END, MessageDigest.getInstance("SHA-256").digest(content));
                w.read(FrameType.OK);
            }
            expect(used(bob, "pool"), 5L * S);
        }
    }

    void aRefusedUploadLeavesAKeptPartialUploadAsItWas() throws Exception {
        byte[] content = random(S, 1);
        Files.write(local.resolve("f"), content);
        try (Client alice = connect(TestKeys.ALICE); Client bob = connect(TestKeys.BOB)) {
            for (int i = 0; i < 5; i++) alice.upload("pool", "full-" + i, local.resolve("f"), false, false);
            // alice replaces full-0 in a full share and loses the connection after 30,000 bytes.
            try (Wire w = new Wire(TestKeys.ALICE).hello()) {
                w.send(FrameType.UPLOAD, new Upload("pool", "full-0", S, Messages.FLAG_OVERWRITE | Messages.FLAG_RESUME).encode());
                w.read(FrameType.UPLOAD_OK);
                w.send(FrameType.DATA, Arrays.copyOf(content, 30_000));
            }
            waitFor(() -> log.stream().anyMatch(l -> l.contains("kept for resume")), "the partial upload to be kept");
            expect(used(bob, "pool"), 5L * S);
            // The file it was to replace is renamed away: her upload now needs room there isn't.
            bob.rename("pool", "full-0", "moved", false);
            // Asked for again without RESUME and refused: the refusal changes nothing.
            expectRefused(ErrorCode.QUOTA_EXCEEDED, () -> alice.upload("pool", "full-0", local.resolve("f"), true, false));
            bob.delete("pool", "moved");
            expect(alice.upload("pool", "full-0", local.resolve("f"), true, true), 30_000L); // still there to resume
        }
    }

    void aPartialUploadOfAnotherSizeIsDiscardedWhenTheNameIsUploadedAgain() throws Exception {
        byte[] content = random(2 * S, 1);
        Files.write(local.resolve("f"), Arrays.copyOf(content, S));
        try (Client alice = connect(TestKeys.ALICE); Client bob = connect(TestKeys.BOB)) {
            try (Wire w = new Wire(TestKeys.ALICE).hello()) {
                w.send(FrameType.UPLOAD, new Upload("pool", "big", 2L * S, Messages.FLAG_RESUME).encode());
                w.read(FrameType.UPLOAD_OK);
                w.send(FrameType.DATA, Arrays.copyOf(content, 30_000));
            } // lost after 30,000 of 200,000 bytes
            waitFor(() -> log.stream().anyMatch(l -> l.contains("kept for resume")), "the partial upload to be kept");
            expect(used(bob, "pool"), 2L * S);
            // bob's upload to the same name is another upload: alice's is neither his to resume nor his to discard.
            Files.write(local.resolve("small"), random(10, 2));
            expect(bob.upload("pool", "big", local.resolve("small"), false, true), 0L);
            bob.delete("pool", "big");
            expect(used(bob, "pool"), 2L * S);
            // alice sends the name again with another size: nothing of that size to resume, and
            // what she held is discarded with its reservation, not left to expire.
            expect(alice.upload("pool", "big", local.resolve("f"), false, true), 0L);
            expect(used(bob, "pool"), (long) S);
            try (var staged = Files.list(root.resolve("pool").resolve(".portus-staging"))) {
                expect(staged.map(p -> p.getFileName().toString()).toList(), List.of());
            }
        }
    }

    void filesTheProtocolHidesStillCountAgainstTheShare() throws Exception {
        Files.write(local.resolve("f"), random(S, 1));
        Files.write(root.resolve("pool").resolve(".dotfile"), new byte[S]);
        Files.write(root.resolve("pool").resolve(java.text.Normalizer.normalize("h\u00e9", java.text.Normalizer.Form.NFD)), new byte[S]);
        try (Client alice = connect(TestKeys.ALICE)) {
            expect(alice.listAll("pool").size(), 0);
            expect(used(alice, "pool"), 2L * S);
            for (int i = 0; i < 3; i++) alice.upload("pool", "full-" + i, local.resolve("f"), false, false);
            expectRefused(ErrorCode.QUOTA_EXCEEDED, () -> alice.upload("pool", "one-more", local.resolve("f"), false, false));
        }
    }

    void anInterruptedUploadKeptForResumeKeepsItsReservation() throws Exception {
        Files.write(local.resolve("f"), random(S, 1));
        try (Client alice = connect(TestKeys.ALICE); Client bob = connect(TestKeys.BOB)) {
            for (int i = 0; i < 4; i++) alice.upload("pool", "full-" + i, local.resolve("f"), false, false);
            try (Wire w = new Wire(TestKeys.ALICE).hello()) {
                w.send(FrameType.UPLOAD, new Upload("pool", "big", S, Messages.FLAG_RESUME).encode());
                w.read(FrameType.UPLOAD_OK);
                w.send(FrameType.DATA, Arrays.copyOf(random(S, 1), 30_000));
            } // the connection is lost with 30,000 of 100,000 bytes sent
            waitFor(() -> log.stream().anyMatch(l -> l.contains("kept for resume")), "the partial upload to be kept");
            expect(used(bob, "pool"), 5L * S); // the declared size, not the 30,000 received
            expectRefused(ErrorCode.QUOTA_EXCEEDED, () -> bob.upload("pool", "other", local.resolve("f"), false, false));
            expect(alice.upload("pool", "big", local.resolve("f"), false, true), 30_000L); // its owner resumes into its own reservation
            expect(used(bob, "pool"), 5L * S);
        }
    }

    // ------------------------------------------------------------------ the model

    /**
     * A second, much simpler statement of the rules: shares as maps of path to size (a folder
     * is -1), grants, capacities. Three thousand random requests go to the real server and to
     * the model, and every answer has to match: the error code, the listing, the bytes used. A
     * disagreement prints the seed and the step that reproduce it.
     */
    void theServerAgreesWithAModelOnRandomRequests() throws Exception {
        long seed = Long.getLong("model.seed", 20261111L);
        Random random = new Random(seed);
        byte[] content = random(120_000, 3);
        Map<String, Map<String, Long>> model = new TreeMap<>();
        for (String share : List.of("alice-files", "bob-files", "team", "public", "pool")) model.put(share, new TreeMap<>());
        Map<String, Long> capacity = Map.of("alice-files", 300_000L, "bob-files", 0L, "team", 200_000L, "public", 0L, "pool", 5L * S);
        List<String> shares = List.of("alice-files", "bob-files", "team", "public", "pool", "nope");
        List<String> names = List.of("a", "b", "d.txt", "é", "é", "f", "f", "f/a", "f/g", "f/g/a", "f/é", "a/b",
                "bad//name", ".hidden", "a​b", "f/../a", "f/.git");

        try (Client aliceClient = connect(TestKeys.ALICE); Client bobClient = connect(TestKeys.BOB)) {
            for (int step = 0; step < 3000; step++) {
                String user = random.nextBoolean() ? "alice" : "bob";
                Client client = user.equals("alice") ? aliceClient : bobClient;
                String share = shares.get(random.nextInt(shares.size()));
                String name = names.get(random.nextInt(names.size()));
                String other = names.get(random.nextInt(names.size()));
                boolean overwrite = random.nextBoolean();
                long size = random.nextInt(4) == 0 ? 0 : random.nextInt(120_000);
                Boolean writable = modelGrant(user, share); // null: no access
                Map<String, Long> files = model.get(share);
                String nfc = Names.normalize(name), otherNfc = Names.normalize(other);
                boolean validName = Names.whyInvalidPath(nfc, 255) == null, validOther = Names.whyInvalidPath(otherNfc, 255) == null;

                String op, expected, actual;
                switch (random.nextInt(7)) {
                    case 0 -> {
                        op = user + " UPLOAD " + share + "/" + printable(name) + " " + size + (overwrite ? " overwrite" : "");
                        if (writable == null) expected = "ACCESS_DENIED";
                        else if (!writable) expected = "READ_ONLY";
                        else if (!validName) expected = "INVALID_NAME";
                        else if (!folderIn(files, Names.parentPath(nfc))) expected = "NOT_FOUND";
                        else if (files.getOrDefault(nfc, 0L) < 0) expected = "NAME_UNAVAILABLE";
                        else if (files.containsKey(nfc) && !overwrite) expected = "ALREADY_EXISTS";
                        else if (capacity.get(share) > 0 && used(files) + Math.max(0, size - files.getOrDefault(nfc, 0L)) > capacity.get(share)) expected = "QUOTA_EXCEEDED";
                        else {
                            expected = "OK";
                            files.put(nfc, size);
                        }
                        Path source = local.resolve("upload");
                        Files.write(source, Arrays.copyOf(content, (int) size));
                        actual = outcome(() -> client.upload(share, name, source, overwrite, random.nextBoolean()));
                    }
                    case 1 -> {
                        boolean recursive = random.nextBoolean();
                        op = user + " DELETE " + share + "/" + printable(name) + (recursive ? " recursive" : "");
                        if (writable == null) expected = "ACCESS_DENIED";
                        else if (!writable) expected = "READ_ONLY";
                        else if (!validName) expected = "INVALID_NAME";
                        else if (!files.containsKey(nfc) || !folderIn(files, Names.parentPath(nfc))) expected = "NOT_FOUND";
                        else if (files.get(nfc) < 0 && !recursive && !inside(files, nfc).isEmpty()) expected = "FOLDER_NOT_EMPTY";
                        else {
                            expected = "OK";
                            for (String gone : inside(files, nfc)) files.remove(gone);
                            files.remove(nfc);
                        }
                        actual = outcome(() -> client.delete(share, name, recursive));
                    }
                    case 2 -> {
                        op = user + " RENAME " + share + "/" + printable(name) + " to " + printable(other) + (overwrite ? " overwrite" : "");
                        boolean folder = files != null && files.getOrDefault(nfc, 0L) < 0;
                        if (writable == null) expected = "ACCESS_DENIED";
                        else if (!writable) expected = "READ_ONLY";
                        else if (!validName || !validOther) expected = "INVALID_NAME";
                        else if (!files.containsKey(nfc) || !folderIn(files, Names.parentPath(otherNfc))) expected = "NOT_FOUND";
                        else if (folder && otherNfc.startsWith(nfc + "/")) expected = "INVALID_MOVE";
                        else if (nfc.equals(otherNfc)) expected = "OK";
                        else if (files.getOrDefault(otherNfc, 0L) < 0) expected = "NAME_UNAVAILABLE";
                        else if (files.containsKey(otherNfc) && (!overwrite || folder)) expected = "ALREADY_EXISTS";
                        else {
                            expected = "OK";
                            for (String moved : inside(files, nfc)) files.put(otherNfc + moved.substring(nfc.length()), files.remove(moved));
                            files.put(otherNfc, files.remove(nfc));
                        }
                        actual = outcome(() -> client.rename(share, name, other, overwrite));
                    }
                    case 3 -> {
                        op = user + " DOWNLOAD " + share + "/" + printable(name);
                        if (writable == null) expected = "ACCESS_DENIED";
                        else if (!validName) expected = "INVALID_NAME";
                        else if (files.getOrDefault(nfc, -1L) < 0) expected = "NOT_FOUND";
                        else expected = "OK " + files.get(nfc);
                        Path target = local.resolve("download");
                        Files.deleteIfExists(target);
                        String result = outcome(() -> client.download(share, name, target, false));
                        actual = result.equals("OK") ? "OK " + Files.size(target) : result;
                    }
                    case 4 -> {
                        String folder = random.nextInt(3) == 0 ? "" : nfc;
                        op = user + " LIST " + share + "/" + printable(folder);
                        if (writable == null) expected = "ACCESS_DENIED";
                        else if (!folder.isEmpty() && !validName) expected = "INVALID_NAME";
                        else if (!folderIn(files, folder)) expected = "NOT_FOUND";
                        else {
                            Map<String, String> direct = new TreeMap<>();
                            for (var entry : files.entrySet()) {
                                String path = entry.getKey();
                                if (Names.parentPath(path).equals(folder)) {
                                    direct.put(Names.lastSegment(path), entry.getValue() < 0 ? "folder" : String.valueOf(entry.getValue()));
                                }
                            }
                            expected = "OK " + direct;
                        }
                        String[] listing = new String[1];
                        String result = outcome(() -> {
                            Map<String, String> seen = new TreeMap<>();
                            for (FileEntry f : client.listAll(share, folder)) seen.put(f.name(), f.folder() ? "folder" : String.valueOf(f.size()));
                            listing[0] = seen.toString();
                        });
                        actual = result.equals("OK") ? "OK " + listing[0] : result;
                    }
                    case 5 -> {
                        op = user + " MKDIR " + share + "/" + printable(name);
                        if (writable == null) expected = "ACCESS_DENIED";
                        else if (!writable) expected = "READ_ONLY";
                        else if (!validName) expected = "INVALID_NAME";
                        else if (!folderIn(files, Names.parentPath(nfc))) expected = "NOT_FOUND";
                        else if (files.containsKey(nfc)) expected = "ALREADY_EXISTS";
                        else {
                            expected = "OK";
                            files.put(nfc, -1L);
                        }
                        actual = outcome(() -> client.mkdir(share, name));
                    }
                    default -> {
                        op = user + " LIST_SHARES";
                        StringBuilder e = new StringBuilder();
                        for (String s : model.keySet()) {
                            Boolean w = modelGrant(user, s);
                            if (w != null) e.append(s).append(w ? " rw " : " ro ").append(capacity.get(s)).append(' ')
                                    .append(used(model.get(s))).append("; ");
                        }
                        expected = e.toString();
                        StringBuilder a = new StringBuilder();
                        for (ShareEntry s : client.listShares()) {
                            a.append(s.name()).append(s.access() == 2 ? " rw " : " ro ").append(s.capacity()).append(' ').append(s.used()).append("; ");
                        }
                        actual = a.toString();
                    }
                }
                if (!expected.equals(actual)) {
                    throw new Failure("seed " + seed + ", step " + step + ": " + op + ": the model says <" + expected
                            + "> and the server <" + actual + ">");
                }
            }
        }
        // And on disk, at the end, exactly what the model holds, at every depth.
        for (var share : Map.of("alice-files", "alice", "bob-files", "bob", "team", "team", "public", "public", "pool", "pool").entrySet()) {
            Path top = root.resolve(share.getValue());
            Map<String, Long> onDisk = new TreeMap<>();
            try (var all = Files.walk(top)) {
                for (Path p : all.filter(p -> !p.equals(top)).toList()) {
                    String path = top.relativize(p).toString().replace(java.io.File.separatorChar, '/');
                    if (path.startsWith(".")) continue; // the server's staging folder
                    onDisk.put(path, Files.isDirectory(p) ? -1L : Files.size(p));
                }
            }
            expect(onDisk, model.get(share.getKey()));
        }
    }

    /** True for "" (the share's own folder) and for a folder the model holds. */
    private static boolean folderIn(Map<String, Long> files, String folder) {
        return folder.isEmpty() || files.getOrDefault(folder, 0L) < 0;
    }

    /** Every path below {@code folder}, at any depth. */
    private static List<String> inside(Map<String, Long> files, String folder) {
        return files.keySet().stream().filter(p -> p.startsWith(folder + "/")).toList();
    }

    private static long used(Map<String, Long> files) {
        return files.values().stream().mapToLong(Long::longValue).filter(v -> v > 0).sum();
    }

    private static Boolean modelGrant(String user, String share) {
        return switch (share) {
            case "alice-files" -> user.equals("alice") ? Boolean.TRUE : null;
            case "bob-files" -> user.equals("bob") ? Boolean.TRUE : null;
            case "team" -> user.equals("alice");
            case "public" -> Boolean.FALSE;
            case "pool" -> Boolean.TRUE;
            default -> null;
        };
    }

    // ------------------------------------------------------------------ the audit log

    void theAuditLogRecordsWhoDidWhatAndDetectsChanges() throws Exception {
        Files.writeString(local.resolve("f"), "x");
        try (Client alice = connect(TestKeys.ALICE); Client bob = connect(TestKeys.BOB)) {
            alice.upload("team", "plan.txt", local.resolve("f"), false, false);
            bob.download("team", "plan.txt", local.resolve("got"), false);
            expectRefused(ErrorCode.READ_ONLY, () -> bob.delete("team", "plan.txt"));
            expectRefused(ErrorCode.ACCESS_DENIED, () -> bob.list("alice-files", "", 0));
            alice.rename("team", "plan.txt", "final.txt", false);
            alice.delete("team", "final.txt");
            // A name built to forge an entry: a line break, tabs, and a plausible next line.
            expectRefused(ErrorCode.INVALID_NAME, () -> bob.delete("bob-files",
                    "x\n99\t2026-01-01T00:00:00Z\tDELETE\talice\t-\t-\tDELETE \"everything\"\t" + "0".repeat(64)));
        }
        try (Socket stranger = TestKeys.handshake(server.port(), TestKeys.MALLORY)) {
            stranger.getInputStream().read(); // TLS 1.3 reports the refusal on the first read
        } catch (IOException expected) {
            // either side may notice first
        }
        waitFor(() -> lines().stream().anyMatch(l -> l.contains("\tAUTH_FAILED\t")), "the refused key to be recorded");
        waitFor(() -> lines().stream().filter(l -> l.contains("\tDISCONNECT\t")).count() >= 2, "both disconnects to be recorded");

        List<String> lines = lines();
        AuditLog.Verdict verdict = AuditLog.verify(auditFile);
        check(verdict.intact(), "the log does not verify: " + verdict.problem());
        expect(verdict.entries(), (long) lines.size());
        for (String line : lines) expect(line.split("\t", -1).length, 8); // the hostile name added no line and no field
        String aliceKey = TestKeys.ALICE.fingerprint(), bobKey = TestKeys.BOB.fingerprint();
        check(has(lines, "CONNECT", "alice", aliceKey), "no CONNECT for alice");
        check(has(lines, "UPLOAD", "alice", aliceKey, "plan.txt", "team"), "no UPLOAD entry");
        check(has(lines, "DOWNLOAD", "bob", bobKey, "plan.txt"), "no DOWNLOAD entry");
        check(has(lines, "ERROR", "bob", bobKey, "READ_ONLY", "DELETE"), "no entry for the refused delete");
        check(has(lines, "ERROR", "bob", bobKey, "ACCESS_DENIED", "alice-files"), "no entry for the refused listing");
        check(has(lines, "RENAME", "alice", aliceKey, "final.txt"), "no RENAME entry");
        check(has(lines, "DELETE", "alice", aliceKey, "final.txt"), "no DELETE entry");
        check(has(lines, "AUTH_FAILED", TestKeys.MALLORY.fingerprint()), "the refused key is not named");
        check(lines.stream().noneMatch(l -> l.startsWith("99\t")), "a name forged an entry");

        // Every way of tampering with the middle is found, at the line where it happened.
        String original = Files.readString(auditFile);
        int target = lines.size() / 2; // zero-based index of the line to attack
        List<String> changed = new ArrayList<>(lines);
        String[] fields = lines.get(target).split("\t", -1);
        fields[3] = "mallory"; // someone else did it
        changed.set(target, String.join("\t", fields));
        check(!changed.get(target).equals(lines.get(target)), "the test changed nothing");
        expectBrokenAt(changed, target + 1, "hash does not match");
        // A forger who rewrites one entry and gives it a correct hash of its own is caught at the
        // next entry, which was hashed over the original: this is what the chain is for.
        String body = String.join("\t", Arrays.copyOf(fields, 7));
        String before = target == 0 ? "0".repeat(64) : lines.get(target - 1).substring(lines.get(target - 1).lastIndexOf('\t') + 1);
        byte[] rehashed = MessageDigest.getInstance("SHA-256").digest((before + "\n" + body).getBytes(StandardCharsets.UTF_8));
        List<String> forged = new ArrayList<>(lines);
        forged.set(target, body + "\t" + HexFormat.of().formatHex(rehashed));
        expectBrokenAt(forged, target + 2, "hash does not match");
        List<String> removed = new ArrayList<>(lines);
        removed.remove(target);
        expectBrokenAt(removed, target + 1, "sequence");
        List<String> swapped = new ArrayList<>(lines);
        swapped.set(target, lines.get(target + 1));
        swapped.set(target + 1, lines.get(target));
        expectBrokenAt(swapped, target + 1, "sequence");
        List<String> inserted = new ArrayList<>(lines);
        inserted.add(target, lines.get(target));
        expectBrokenAt(inserted, target + 2, "sequence");
        Files.writeString(auditFile, original.substring(0, original.length() - 10)); // cut inside the last line
        check(!AuditLog.verify(auditFile).intact(), "a torn last line verified");

        // Cutting whole entries off the end leaves a chain that verifies: only the last hash,
        // kept elsewhere, shows it. The verifier takes that hash and says so.
        Files.writeString(auditFile, String.join("\n", lines.subList(0, lines.size() - 2)) + "\n");
        AuditLog.Verdict shortened = AuditLog.verify(auditFile);
        check(shortened.intact(), "a log cut at a line boundary should still chain");
        check(!shortened.lastHash().equals(verdict.lastHash()), "the last hash did not change");

        // The log escapes on its own account, whatever its callers did or didn't do.
        Path direct = root.resolve("direct.log");
        try (AuditLog raw = new AuditLog(direct, System::currentTimeMillis)) {
            raw.record("EVENT\tX", "user\nname", "key\twith\ttabs", "peer\u001b[2J", "a\tb\nc\u2028d");
            raw.record("NEXT", null, null, null, "");
        }
        List<String> written = Files.readAllLines(direct);
        expect(written.size(), 2);
        for (String line : written) {
            expect(line.split("\t", -1).length, 8);
            check(line.chars().noneMatch(c -> Character.isISOControl(c) && c != '\t'), "a control character reached the log");
        }
        check(AuditLog.verify(direct).intact(), "an escaped entry does not verify");

        // A server won't append to a log that doesn't verify, and continues one that does.
        Files.writeString(auditFile, String.join("\n", changed) + "\n");
        try {
            new AuditLog(auditFile, System::currentTimeMillis).close();
            throw new Failure("opened a log that does not verify");
        } catch (IOException expected) {
            check(expected.getMessage().contains("does not verify"), expected.getMessage());
        }
        Files.writeString(auditFile, original);
        audit.close();
        try (AuditLog reopened = new AuditLog(auditFile, System::currentTimeMillis)) {
            reopened.record("NOTE", "tester", null, null, "after a restart");
        }
        AuditLog.Verdict continued = AuditLog.verify(auditFile);
        check(continued.intact(), "the chain broke across a restart: " + continued.problem());
        expect(continued.entries(), verdict.entries() + 1);
    }

    void nothingIsChangedWhileTheAuditLogCannotBeWritten() throws Exception {
        Files.writeString(local.resolve("f"), "new");
        Files.writeString(root.resolve("pool/kept.txt"), "kept");
        try (Client alice = connect(TestKeys.ALICE)) {
            alice.ping();
            audit.close(); // from here every write to the audit log fails, as on a full disk
            expectRefused(ErrorCode.STORAGE_ERROR, () -> alice.upload("pool", "new.txt", local.resolve("f"), false, false));
            expectRefused(ErrorCode.STORAGE_ERROR, () -> alice.upload("pool", "kept.txt", local.resolve("f"), true, false));
            expectRefused(ErrorCode.STORAGE_ERROR, () -> alice.delete("pool", "kept.txt"));
            expectRefused(ErrorCode.STORAGE_ERROR, () -> alice.rename("pool", "kept.txt", "moved.txt", true));
            expect(Files.readString(root.resolve("pool/kept.txt")), "kept");
            try (var files = Files.list(root.resolve("pool"))) {
                expect(files.filter(Files::isRegularFile).count(), 1L);
            }
            // Reads are still served, and the operator is told they are going unrecorded.
            expect(alice.listAll("pool").get(0).name(), "kept.txt");
            alice.download("pool", "kept.txt", local.resolve("got"), false);
            expect(Files.readString(local.resolve("got")), "kept");
            expect(used(alice, "pool"), 4L); // and no reservation was left behind by the refused uploads
        }
        check(log.stream().anyMatch(l -> l.contains("ALERT: THE AUDIT LOG COULD NOT BE WRITTEN") && l.contains("refused")),
                "no alert in the server log: " + log);
    }

    void aLogCutShortByACrashIsRecoveredAndEarlierDamageIsNot() throws Exception {
        Files.writeString(local.resolve("f"), "x");
        try (Client alice = connect(TestKeys.ALICE)) {
            alice.upload("pool", "a.txt", local.resolve("f"), false, false);
            alice.delete("pool", "a.txt");
        }
        waitFor(() -> lines().stream().anyMatch(l -> l.contains("\tDISCONNECT\t")), "the disconnect to be recorded");
        server.close();
        audit.close();
        String whole = Files.readString(auditFile);
        List<String> before = lines();
        int cut = before.get(before.size() - 1).length() / 2 + 1; // half of the last line never reached the disk
        Files.writeString(auditFile, whole.substring(0, whole.length() - cut));
        check(!AuditLog.verify(auditFile).intact(), "a torn file should not verify as it stands");

        try (AuditLog reopened = new AuditLog(auditFile, System::currentTimeMillis)) {
            reopened.record("NOTE", "tester", null, null, "after recovery");
        }
        List<String> after = lines();
        AuditLog.Verdict verdict = AuditLog.verify(auditFile);
        check(verdict.intact(), "the recovered log does not verify: " + verdict.problem());
        expect(after.size(), before.size() + 1); // the torn entry is gone; a recovery entry and the new one follow
        expect(after.subList(0, before.size() - 1), before.subList(0, before.size() - 1)); // nothing earlier was touched
        String recovery = after.get(before.size() - 1);
        check(recovery.contains("\tRECOVERED\t") && recovery.contains((before.get(before.size() - 1).length() + 1 - cut) + " bytes were discarded"),
                "no recovery entry naming the bytes dropped: " + recovery);

        // The same torn tail with a changed entry before it is not a crash, and is refused.
        List<String> tampered = new ArrayList<>(after);
        tampered.set(1, tampered.get(1).replace("\talice\t", "\tbob\t"));
        String joined = String.join("\n", tampered) + "\n";
        Files.writeString(auditFile, joined.substring(0, joined.length() - 20));
        try {
            new AuditLog(auditFile, System::currentTimeMillis).close();
            throw new Failure("opened a log with damage before its last line");
        } catch (IOException expected) {
            check(expected.getMessage().contains("line 2"), expected.getMessage());
        }
        check(Files.readString(auditFile).length() == joined.length() - 20, "a refused log was modified");
    }

    void anchorsShowEntriesRemovedFromTheEndOrALogRewritten() throws Exception {
        Path logFile = root.resolve("anchored.log"), anchors = root.resolve("anchors.txt");
        long[] now = {java.time.Instant.parse("2026-03-01T10:00:00Z").toEpochMilli()};
        try (AuditLog anchored = new AuditLog(logFile, () -> now[0])) {
            anchored.anchorTo(anchors, 3);
            for (int i = 1; i <= 7; i++) anchored.record("EVENT", "alice", null, null, "entry " + i);
            now[0] += 24 * 60 * 60_000L; // the next day
            anchored.record("EVENT", "alice", null, null, "entry 8");
        }
        // Anchored at the first entry of each day and at every third entry: 1, 3, 6, 8.
        expect(Files.readAllLines(anchors).stream().map(l -> l.split("\t")[1]).toList(), List.of("1", "3", "6", "8"));
        expect(AuditLog.verifyAnchors(logFile, anchors), null);

        List<String> entries = Files.readAllLines(logFile);
        Files.writeString(logFile, String.join("\n", entries.subList(0, 6)) + "\n"); // the last two entries removed
        check(AuditLog.verify(logFile).intact(), "the chain alone can't see this");
        String shortened = AuditLog.verifyAnchors(logFile, anchors);
        check(shortened != null && shortened.contains("removed from the end"), "not detected: " + shortened);

        Files.delete(logFile); // the whole log rewritten: eight entries again, every hash consistent
        try (AuditLog rewritten = new AuditLog(logFile, () -> now[0])) {
            for (int i = 1; i <= 8; i++) rewritten.record("EVENT", "alice", null, null, i == 5 ? "something else" : "entry " + i);
        }
        check(AuditLog.verify(logFile).intact(), "the chain alone can't see this either");
        String replaced = AuditLog.verifyAnchors(logFile, anchors);
        check(replaced != null && replaced.contains("is not the one anchored"), "not detected: " + replaced);
    }

    void aRejectedConfigurationIsAnAlertAndAnAuditEntry() throws Exception {
        Path config = root.resolve("portus.conf");
        Files.writeString(config, "share team /srv/team\nshare pub /srv/pub\ngrant bob team rw\ngrant * pub rw\n");
        List<String> serverLog = new ArrayList<>();
        Policy.FromFile source = new Policy.FromFile(config, portus.server.Server.configReporter(audit, serverLog::add));
        check(serverLog.stream().anyMatch(l -> l.contains("WARNING") && l.contains("pub") && l.contains("every authorized user")),
                "no warning for a read-write grant to everyone: " + serverLog);
        check(has(lines(), "CONFIG_WARNING", "pub"), "the warning is not in the audit log");

        rewrite(config, "share team /srv/team\nshare pub /srv/pub\ngrant * pub ro\ngrant bob taem ro\n"); // bob's write access removed, with a typo
        expect(source.get().lookup("bob", "team").writable(), true); // so it is NOT removed, and that must be loud
        check(serverLog.stream().anyMatch(l -> l.startsWith("ALERT: CONFIGURATION NOT RELOADED") && l.contains("line 4")),
                "no alert for the rejected configuration: " + serverLog);
        check(has(lines(), "CONFIG_REJECTED", "line 4"), "the rejection is not in the audit log");
        source.get();
        expect(lines().stream().filter(l -> l.contains("\tCONFIG_REJECTED\t")).count(), 1L); // once per broken version, not per request

        rewrite(config, "share team /srv/team\nshare pub /srv/pub\ngrant * pub ro\ngrant bob team ro\n");
        expect(source.get().lookup("bob", "team").writable(), false);
        check(has(lines(), "CONFIG_RELOADED"), "the reload is not in the audit log");
    }

    // ------------------------------------------------------------------ the authorized-keys file

    void aMalformedAuthorizedKeysLineIsRefusedLoudly() throws Exception {
        String alice = TestKeys.ALICE.fingerprint(), bob = TestKeys.BOB.fingerprint(), mallory = TestKeys.MALLORY.fingerprint();
        // The key as it was pasted in the field: the prefix twice. It authorizes nobody, and said nothing.
        String pastedTwice = "SHA256:" + mallory + " mallory";
        Files.writeString(authorizedKeys, String.join("\n",
                "# keys",
                alice + " alice",
                pastedTwice,                                                  // line 3
                mallory.substring(0, mallory.length() - 1) + " short",       // line 4: 42 characters
                mallory + "A long",                                           // line 5: 44 characters
                mallory.replace(mallory.charAt(20), '-') + " alphabet",       // line 6: not base64
                mallory + " two names",                                       // line 7: three fields
                mallory + " bad/name",                                        // line 8
                "",
                bob + " bob",
                alice + " alice-again",                                       // line 11: a key listed twice
                mallory.substring(0, 49) + "B nonzero") + "\n");               // line 12: 43 base64 characters no hash can produce

        // Unit level: only the well-formed lines are in the list.
        expect(new portus.server.AuthorizedKeys(authorizedKeys).load(), Map.of(alice, "alice", bob, "bob"));
        // And the line keygen prints is one of them.
        check(portus.protocol.tls.Keygen.passphraseAdvice("short-pass1".toCharArray()).contains("11 characters"), "no warning for 11 characters");
        check(portus.protocol.tls.Keygen.passphraseAdvice("twelve-chars".toCharArray()) == null, "a warning for 12 characters");
        check(portus.protocol.tls.Keygen.nextSteps(TestKeys.SERVER, "server").stream().noneMatch(l -> l.contains(TestKeys.SERVER.fingerprint())),
                "keygen offered the server's own key as an authorized-keys line");
        expect(portus.protocol.tls.Keygen.nextSteps(TestKeys.MALLORY, "mallory").get(1),
                portus.protocol.tls.Keygen.authorizedKeysLine(TestKeys.MALLORY, "mallory"));
        Path printed = Files.writeString(root.resolve("printed"), portus.protocol.tls.Keygen.authorizedKeysLine(TestKeys.MALLORY, "mallory") + "\n");
        expect(new portus.server.AuthorizedKeys(printed).load(), Map.of(mallory, "mallory"));
        Files.writeString(printed, portus.protocol.tls.Keygen.authorizedKeysLine(TestKeys.MALLORY, "not a user name") + "\n");
        expect(new portus.server.AuthorizedKeys(printed).load(), Map.of()); // a placeholder, refused, not a wrong name accepted

        try (Client a = connect(TestKeys.ALICE)) {
            a.ping();
        }
        try {
            connect(TestKeys.MALLORY).close();
            throw new Failure("a key on a malformed line was accepted");
        } catch (IOException expected) {
        }
        for (int line : new int[]{3, 4, 5, 6, 7, 8, 11, 12}) {
            waitFor(() -> log.stream().anyMatch(l -> l.startsWith("ALERT: AUTHORIZED KEYS") && l.contains("line " + line + " ")),
                    "an alert for line " + line + " of the authorized keys; log: " + log);
            check(has(lines(), "KEYS_REJECTED", "line " + line + " "), "line " + line + " is not in the audit log: " + lines());
        }
        check(log.stream().noneMatch(l -> l.contains("AUTHORIZED KEYS") && (l.contains("line 2 ") || l.contains("line 10 "))), "a good line was reported");

        // Once per version of the file, not once per connection or per check.
        long reported = lines().stream().filter(l -> l.contains("\tKEYS_REJECTED\t")).count();
        expect(reported, 8L);
        try (Client a = connect(TestKeys.ALICE); Client b = connect(TestKeys.BOB)) {
            a.ping();
            b.ping();
            awaitRevocationChecks(2);
        }
        expect(lines().stream().filter(l -> l.contains("\tKEYS_REJECTED\t")).count(), reported);

        // On reload too, with nobody connected: a corrected file is quiet, a newly broken one is not.
        TestKeys.authorizeAliceAndBob(authorizedKeys);
        awaitRevocationChecks(2);
        expect(lines().stream().filter(l -> l.contains("\tKEYS_REJECTED\t")).count(), reported);
        Files.writeString(authorizedKeys, alice + " alice\nSHA256:tooshort bob\n");
        waitFor(() -> lines().stream().filter(l -> l.contains("\tKEYS_REJECTED\t")).count() == reported + 1, "the reload to be reported");
        check(has(lines(), "KEYS_REJECTED", "line 2 "), "the reloaded file's bad line is not in the audit log");
    }

    // ------------------------------------------------------------------ anchors must never stall a request

    void aHungAnchorTargetDoesNotStallRequests() throws Exception {
        Path pipe = root.resolve("anchor-pipe");
        try {
            if (new ProcessBuilder("mkfifo", pipe.toString()).start().waitFor() != 0) throw new IOException("mkfifo failed");
        } catch (IOException noPipes) {
            throw new Skipped("no mkfifo: this system has no named pipes");
        }
        // Git for Windows has an mkfifo too, but it makes nothing Java can open as a pipe: either
        // nothing at that path or an ordinary file, which a write never blocks on.
        boolean isPipe;
        try {
            isPipe = Files.readAttributes(pipe, java.nio.file.attribute.BasicFileAttributes.class, java.nio.file.LinkOption.NOFOLLOW_LINKS).isOther();
        } catch (IOException nothingThere) {
            isPipe = false;
        }
        if (!isPipe) throw new Skipped("mkfifo made no named pipe: this system has none Java can use");
        // Opening a pipe nobody reads blocks for ever: what a hung network mount does to a write.
        audit.anchorTo(pipe, 1, 60_000, 300, log::add);
        Files.write(local.resolve("f"), random(10_000, 1));
        Throwable[] failure = {null};
        Thread request = Thread.ofPlatform().daemon(true).start(() -> {
            try (Client alice = connect(TestKeys.ALICE)) {
                alice.upload("alice-files", "f", local.resolve("f"), false, false);
                alice.rename("alice-files", "f", "g", false);
                alice.delete("alice-files", "g");
            } catch (Throwable e) {
                failure[0] = e;
            }
        });
        request.join(4_000);
        boolean stalled = request.isAlive();
        List<String> received = new CopyOnWriteArrayList<>();
        try {
            check(!stalled, "requests waited on an anchor file that cannot be written");
            check(failure[0] == null, "a request failed because the anchor could not be written: " + failure[0]);
            waitFor(() -> log.stream().anyMatch(l -> l.startsWith("ALERT: AUDIT ANCHORS ARE NOT BEING WRITTEN")),
                    "an alert that anchors are not being written; log: " + log);
            waitFor(() -> has(lines(), "ANCHOR_FAILED"), "the failure to be in the audit log");
            // Still serving, still recording.
            try (Client bob = connect(TestKeys.BOB)) {
                bob.ping();
            }
            check(AuditLog.verify(auditFile).intact(), "the audit log does not verify");
        } finally {
            // Read the pipe: releases the writer whether or not the test passed, so nothing is left blocked.
            Thread reader = Thread.ofPlatform().daemon(true).start(() -> {
                while (Files.exists(pipe)) { // each writer that closes ends one read; open again for the next
                    try (var in = Files.newBufferedReader(pipe)) {
                        for (String line; (line = in.readLine()) != null; ) received.add(line);
                    } catch (IOException ignored) {
                    }
                }
            });
            if (stalled) request.join(4_000);
            reader.join(100);
        }
        // Once the target can be written again, the anchors that were held back arrive, in order.
        waitFor(() -> received.size() >= 3, "the held-back anchors to be written once the target is readable");
        long previous = 0;
        for (String line : received) {
            long entry = Long.parseLong(line.split("\t")[1]);
            check(entry > previous, "anchors out of order: " + received);
            previous = entry;
        }
        waitFor(() -> has(lines(), "ANCHOR_RESUMED"), "the recovery to be in the audit log");
    }

    void anchorsFollowTheHeadOnATimer() throws Exception {
        Path logFile = root.resolve("timed.log"), anchors = root.resolve("timed-anchors.txt");
        long[] now = {java.time.Instant.parse("2026-03-01T10:00:00Z").toEpochMilli()};
        long[] nanos = {1_000_000_000L};
        try (AuditLog timed = new AuditLog(logFile, () -> now[0])) {
            // No timer thread: the test is the timer, and its clock moves only when told to.
            timed.anchorTo(anchors, 1_000, 50, 2_000, log::add, () -> nanos[0], false);
            timed.record("EVENT", "alice", null, null, "entry 1"); // anchored: the first entry of the day
            timed.record("EVENT", "alice", null, null, "entry 2"); // not due by count for another 998 entries
            nanos[0] += 49_000_000L;
            timed.anchorTick(); // 49 ms: the period has not passed
            nanos[0] += 1_000_000L;
            timed.anchorTick(); // 50 ms: it has
            waitFor(() -> Files.exists(anchors) && Files.readAllLines(anchors).stream().anyMatch(l -> l.split("\t")[1].equals("2")),
                    "entry 2 to be anchored by the timer");
            for (int i = 0; i < 6; i++) { // six periods with an unchanged head: nothing more is due
                nanos[0] += 50_000_000L;
                timed.anchorTick();
            }
            timed.record("EVENT", "alice", null, null, "entry 3");
            timed.anchorTick(); // same instant as the last timed anchor: not due yet
            nanos[0] += 50_000_000L;
            timed.anchorTick();
            waitFor(() -> Files.readAllLines(anchors).stream().anyMatch(l -> l.split("\t")[1].equals("3")),
                    "entry 3 to be anchored by the timer");
            // The writer keeps order, so an anchor queued by mistake above would show up here.
            expect(Files.readAllLines(anchors).stream().map(l -> l.split("\t")[1]).toList(), List.of("1", "2", "3"));
        }
        expect(AuditLog.verifyAnchors(logFile, anchors), null);
    }

    void aTimedAnchorWaitsForItsPeriod() throws Exception {
        Path logFile = root.resolve("period.log"), anchors = root.resolve("period-anchors.txt");
        long[] nanos = {1_000_000_000L};
        try (AuditLog timed = new AuditLog(logFile, System::currentTimeMillis)) {
            timed.anchorTo(anchors, 1_000, 50, 2_000, log::add, () -> nanos[0], false);
            timed.record("EVENT", "alice", null, null, "entry 1");
            waitFor(() -> Files.exists(anchors) && Files.readAllLines(anchors).size() == 1, "the first entry of the day to be anchored");
            timed.record("EVENT", "alice", null, null, "entry 2");
            for (int i = 0; i < 49; i++) { // 49 ticks of 1 ms: never a whole period
                nanos[0] += 1_000_000L;
                timed.anchorTick();
            }
            timed.record("EVENT", "alice", null, null, "entry 3");
            timed.anchorHead(); // a deliberate anchor goes through the same writer, after anything the ticks queued
            waitFor(() -> Files.readAllLines(anchors).size() >= 2, "the deliberate anchor");
            // Had a tick anchored entry 2 early, it would be here, between 1 and 3.
            expect(Files.readAllLines(anchors).stream().map(l -> l.split("\t")[1]).toList(), List.of("1", "3"));
        }
    }

    private void expectBrokenAt(List<String> lines, int lineNumber, String why) throws IOException {
        Path copy = root.resolve("tampered.log");
        Files.writeString(copy, String.join("\n", lines) + "\n");
        AuditLog.Verdict verdict = AuditLog.verify(copy);
        check(!verdict.intact(), "a tampered log verified");
        check(verdict.problem().startsWith("line " + lineNumber + ":") && verdict.problem().contains(why),
                "expected a problem at line " + lineNumber + " (" + why + ") but got: " + verdict.problem());
    }

    private List<String> lines() throws IOException {
        return Files.readAllLines(auditFile);
    }

    private static boolean has(List<String> lines, String event, String... parts) {
        return lines.stream().anyMatch(l -> l.split("\t", -1)[2].equals(event) && Arrays.stream(parts).allMatch(l::contains));
    }

    // ------------------------------------------------------------------ revocation during a transfer

    void aKeyRevokedDuringAnUploadLosesTheUpload() throws Exception {
        try (Wire bob = new Wire(TestKeys.BOB).hello()) {
            bob.send(FrameType.UPLOAD, new Upload("bob-files", "secret.bin", 5_000_000, 0).encode());
            bob.read(FrameType.UPLOAD_OK);
            bob.send(FrameType.DATA, new byte[65_536]);
            Files.writeString(authorizedKeys, TestKeys.ALICE.fingerprint() + " alice\n"); // bob is removed
            long start = System.nanoTime();
            boolean cutOff = false;
            try {
                for (int i = 0; i < 400 && !cutOff; i++) { // keeps sending: the upload is live when the key goes
                    bob.send(FrameType.DATA, new byte[1000]);
                    Thread.sleep(10);
                }
            } catch (IOException closed) {
                cutOff = true;
            }
            check(cutOff, "a revoked key kept uploading for 4 s");
            check((System.nanoTime() - start) / 1_000_000 < 3000, "cut off too late");
        }
        check(!Files.exists(root.resolve("bob/secret.bin")), "the upload of a revoked key was stored");
        waitFor(() -> lines().stream().anyMatch(l -> l.contains("ACCESS_REVOKED") && l.contains("\tbob\t")), "the revocation to be recorded");
        try {
            connect(TestKeys.BOB).close();
            throw new Failure("a revoked key connected again");
        } catch (IOException expected) {
            // refused
        }
        try (Client alice = connect(TestKeys.ALICE)) {
            alice.ping(); // nobody else is affected
        }
    }

    void aKeyRevokedDuringADownloadGetsNoMore() throws Exception {
        Files.write(root.resolve("public/big.bin"), random(48 * 1024 * 1024, 4));
        try (Wire bob = new Wire(TestKeys.BOB).hello()) {
            bob.send(FrameType.DOWNLOAD, new Download("public", "big.bin", 0).encode());
            bob.read(FrameType.DOWNLOAD_OK);
            bob.read(FrameType.DATA);
            Files.writeString(authorizedKeys, TestKeys.ALICE.fingerprint() + " alice\n");
            awaitRevocationChecks(2); // bob has read 64 KiB of 48 MiB
            long received = 65_536;
            boolean ended = false;
            try {
                while (true) {
                    Frame f = bob.readFrame();
                    if (f.type == FrameType.END) {
                        ended = true;
                        break;
                    }
                    if (f.type == FrameType.ERROR) break;
                    received += f.payload.length;
                }
            } catch (IOException cut) {
                // the connection was closed under the transfer
            }
            check(!ended, "a revoked key received the whole file");
            check(received < 48L * 1024 * 1024, "all " + received + " bytes arrived");
        }
    }

    // ---------------------------------------------------------------- helpers

    private record Frame(FrameType type, byte[] payload) {
    }

    private final class Wire implements AutoCloseable {
        private final Socket socket;
        private final InputStream in;

        Wire(Identity who) throws IOException {
            socket = TestKeys.handshake(server.port(), who);
            in = socket.getInputStream();
        }

        Wire hello() throws IOException {
            send(FrameType.HELLO, new Hello(1, 1).encode());
            read(FrameType.HELLO_OK);
            return this;
        }

        void send(FrameType type, byte[] payload) throws IOException {
            socket.getOutputStream().write(Frames.encode(type, payload));
            socket.getOutputStream().flush();
        }

        byte[] readFrameBytes() throws IOException {
            byte[] header = in.readNBytes(5);
            if (header.length < 5) throw new EOFException("the server closed");
            int length = ByteBuffer.wrap(header, 1, 4).getInt();
            byte[] payload = in.readNBytes(length);
            if (payload.length < length) throw new EOFException("the server closed inside a frame");
            byte[] frame = Arrays.copyOf(header, 5 + length);
            System.arraycopy(payload, 0, frame, 5, length);
            return frame;
        }

        Frame readFrame() throws IOException {
            byte[] frame = readFrameBytes();
            return new Frame(FrameType.lookup(frame[0] & 0xFF), Arrays.copyOfRange(frame, 5, frame.length));
        }

        byte[] read(FrameType expected) throws IOException {
            Frame frame = readFrame();
            if (frame.type != expected) throw new Failure("expected " + expected + " but got " + frame.type + " " + hex(frame.payload));
            return frame.payload;
        }

        void expectError(ErrorCode error, boolean fatal) throws IOException {
            ErrorMessage message = ErrorMessage.parse(read(FrameType.ERROR));
            expect(ErrorCode.lookup(message.code()), error);
            expect(message.fatal(), fatal);
        }

        @Override
        public void close() throws IOException {
            socket.close();
        }
    }

    private Client connect(Identity who) throws IOException {
        return TestKeys.connect(server.port(), who);
    }

    private static long used(Client client, String share) throws IOException {
        return client.listShares().stream().filter(s -> s.name().equals(share)).findFirst().orElseThrow().used();
    }

    private interface Request {
        void run() throws IOException;
    }

    private static String outcome(Request request) throws IOException {
        try {
            request.run();
            return "OK";
        } catch (RequestFailedException e) {
            return String.valueOf(e.error);
        }
    }

    private static void expectRefused(ErrorCode error, Request request) throws IOException {
        expect(outcome(request), error.name());
    }

    private interface Condition {
        boolean holds() throws Exception;
    }

    /**
     * Replaces a watched file so that a reload must see a change: its modification time is moved
     * a second past the old one, so a coarse file-system clock can't hide the edit.
     */
    private static void rewrite(Path file, String text) throws IOException {
        java.nio.file.attribute.FileTime before = Files.getLastModifiedTime(file);
        Files.writeString(file, text);
        Files.setLastModifiedTime(file, java.nio.file.attribute.FileTime.fromMillis(before.toMillis() + 1_000));
    }

        /** Waits until the server has re-read the authorized keys {@code more} more times. */
    private void awaitRevocationChecks(int more) throws Exception {
        long target = server.revocationChecks() + more;
        waitFor(() -> server.revocationChecks() >= target, more + " more checks of the authorized keys");
    }

    private static void waitFor(Condition condition, String what) throws Exception {
        long end = System.nanoTime() + 8_000_000_000L;
        while (System.nanoTime() < end) {
            if (condition.holds()) return;
            Thread.sleep(20);
        }
        throw new Failure("timed out waiting for " + what);
    }

    private static String printable(String name) {
        return portus.protocol.SafeText.escape(name);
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

    private void setUp() throws IOException {
        root = Files.createTempDirectory("portus-auth-test");
        local = Files.createDirectory(root.resolve("local"));
        authorizedKeys = TestKeys.authorizeAliceAndBob(root.resolve("authorized_keys"));
        auditFile = root.resolve("audit.log");
        audit = new AuditLog(auditFile, System::currentTimeMillis);
        policy.set(standardPolicy());
        server = new FileServer(policy::get, new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), FAST, log::add,
                TestKeys.SERVER, authorizedKeys, System::currentTimeMillis, audit);
        server.start();
    }

    private void tearDown() throws IOException {
        server.close();
        audit.close();
        try (var paths = Files.walk(root)) {
            paths.sorted(Comparator.reverseOrder()).forEach(p -> p.toFile().delete());
        }
    }

    public static void main(String[] args) throws Exception {
        TestRun.run(AuthorizationTest.class, args);
    }
}
