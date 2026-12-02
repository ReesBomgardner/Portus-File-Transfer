package portus.protocol.tls;

import java.io.Console;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.TimeUnit;

/**
 * Creates a key: an Ed25519 key pair and its self-signed certificate in a PKCS12 keystore, made
 * by the JDK's own {@code keytool} (ADR-0002, decisions 3, 9 and 11). No cryptography is
 * implemented here.
 *
 * <p>Usage: {@code Keygen <file> [name]}. Prompts for a passphrase and prints the fingerprint.
 */
public final class Keygen {
    /**
     * PBKDF2 iterations for all three places a PKCS12 file can be attacked through: the private
     * key, the certificate bag and the integrity check. Raising only the first leaves the other
     * two at the JDK's 10,000, and a guess can be tested against whichever is cheapest.
     */
    static final int ITERATIONS = 600_000;

    private Keygen() {
    }

    public static void main(String[] args) throws IOException {
        if (args.length < 1 || args.length > 2) {
            System.out.println("Usage: portus-keygen <file> [name]");
            System.exit(2);
        }
        Console console = System.console();
        if (console == null) {
            System.out.println("portus-keygen needs a terminal to ask for the passphrase.");
            System.exit(1);
        }
        char[] passphrase = console.readPassword("Passphrase for the new key: ");
        char[] again = console.readPassword("Again: ");
        if (passphrase == null || !Arrays.equals(passphrase, again)) {
            System.out.println("The passphrases don't match. Nothing was created.");
            System.exit(1);
        }
        Path file = Path.of(args[0]);
        try {
            String name = args.length > 1 ? args[1] : "portus";
            Identity identity = create(file, passphrase, name);
            System.out.println("Created " + file);
            System.out.println("Fingerprint: " + identity.fingerprint());
            nextSteps(identity, name).forEach(System.out::println);
            String advice = passphraseAdvice(passphrase);
            if (advice != null) System.out.println(advice);
        } catch (IOException e) {
            System.out.println("Could not create the key: " + e.getMessage());
            System.exit(1);
        }
    }

    /** Passphrases shorter than this are warned about, never refused. */
    public static final int ADVISED_PASSPHRASE_LENGTH = 12;

    /**
     * A warning for a short passphrase, or null. The passphrase is all that protects a key file
     * that is copied or backed up; a server's, whose passphrase file sits beside it, gains less.
     */
    public static String passphraseAdvice(char[] passphrase) {
        if (passphrase.length >= ADVISED_PASSPHRASE_LENGTH) return null;
        return "Warning: the passphrase is " + passphrase.length + " characters. If this key file is ever copied or backed up,"
                + " the passphrase is all that protects it: " + ADVISED_PASSPHRASE_LENGTH + " or more is advised"
                + " (run keygen again to replace the key).";
    }

    /**
     * What to do with the new key. A key named "server" is taken to be one: its fingerprint is
     * what clients compare, and the authorized-keys line is left out, since pasting the server's
     * own key there is a mistake the hint would invite.
     */
    public static List<String> nextSteps(Identity identity, String name) {
        if (name.equalsIgnoreCase("server")) {
            return List.of("For a server key: clients compare this fingerprint when they first connect. It does not go in authorized_keys.");
        }
        return List.of("For a client key, the line to add to the server's authorized-keys file, whole and unchanged:",
                authorizedKeysLine(identity, name));
    }

    /**
     * The line that authorizes {@code identity} as {@code name}. If the name is not one the
     * server takes as a user name, a placeholder the server refuses stands in for it, so the line can't be pasted
     * unread and refused.
     */
    public static String authorizedKeysLine(Identity identity, String name) {
        return identity.fingerprint() + " " + (name.matches("[A-Za-z0-9._-]{1,64}") ? name : "<user-name>");
    }

    /** Creates the keystore at {@code file}, readable only by its owner, and opens it. Never overwrites. */
    public static Identity create(Path file, char[] passphrase, String name) throws IOException {
        if (passphrase.length < 6) throw new IOException("the passphrase must be at least 6 characters (keytool's minimum)");
        if (Files.exists(file)) throw new IOException(file + " already exists; a key is never overwritten");
        if (!name.matches("[A-Za-z0-9 ._-]{1,64}")) throw new IOException("the name may use letters, digits, space, '.', '_' and '-'");
        Path parent = file.toAbsolutePath().getParent();
        // keytool creates its file with the default permissions, so it works in a directory
        // nobody else can enter; the finished file is made private before it is moved out.
        Path scratch = Files.createTempDirectory(parent, ".keygen-");
        try {
            trySetPermissions(scratch, "rwx------");
            Path made = scratch.resolve("key.p12");
            List<String> command = List.of(
                    Path.of(System.getProperty("java.home"), "bin", "keytool").toString(),
                    "-J-Dkeystore.pkcs12.keyPbeIterationCount=" + ITERATIONS,
                    "-J-Dkeystore.pkcs12.certPbeIterationCount=" + ITERATIONS,
                    "-J-Dkeystore.pkcs12.macIterationCount=" + ITERATIONS,
                    "-genkeypair", "-alias", Identity.ALIAS, "-keyalg", "Ed25519",
                    "-dname", "CN=" + name, "-validity", "36500",
                    "-storetype", "PKCS12", "-keystore", made.toString());
            ProcessBuilder builder = new ProcessBuilder(command).redirectErrorStream(true);
            builder.environment().remove("JAVA_TOOL_OPTIONS");
            Process keytool = builder.start();
            // The passphrase goes to keytool's standard input (it asks twice), never onto its
            // command line or into its environment, where other processes could read it.
            byte[] line = (new String(passphrase) + "\n").getBytes(StandardCharsets.UTF_8);
            keytool.getOutputStream().write(line);
            keytool.getOutputStream().write(line);
            keytool.getOutputStream().close();
            String output = new String(keytool.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
            try {
                if (!keytool.waitFor(120, TimeUnit.SECONDS)) {
                    keytool.destroyForcibly();
                    throw new IOException("keytool did not finish");
                }
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                throw new IOException("interrupted");
            }
            if (keytool.exitValue() != 0 || !Files.exists(made)) {
                throw new IOException("keytool failed: " + output.strip());
            }
            trySetPermissions(made, "rw-------");
            Files.move(made, file, StandardCopyOption.ATOMIC_MOVE);
        } finally {
            Files.deleteIfExists(scratch.resolve("key.p12"));
            Files.deleteIfExists(scratch);
        }
        return Identity.load(file, passphrase);
    }

    private static void trySetPermissions(Path path, String permissions) throws IOException {
        if (permissions.equals("rw-------")) {
            Identity.makePrivate(path); // on Windows, an access list with the owner alone
            return;
        }
        try {
            Files.setPosixFilePermissions(path, PosixFilePermissions.fromString(permissions));
        } catch (UnsupportedOperationException notPosix) {
            // Windows: the folder keeps the access list it inherits
        }
    }
}
