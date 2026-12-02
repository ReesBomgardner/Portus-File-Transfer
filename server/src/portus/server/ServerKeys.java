package portus.server;

import portus.protocol.tls.Identity;

import java.io.Console;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;

/**
 * Where the server gets the passphrase of its own key (ADR-0002, decision 10): from a file only
 * its user can read, or, started by hand, from the terminal. Never from an environment variable
 * (visible in {@code docker inspect} and /proc) and never from the command line.
 */
public final class ServerKeys {
    private ServerKeys() {
    }

    /** The passphrase in {@code file} (its first line). Refuses a file other users can read. */
    public static char[] passphraseFrom(Path file) throws IOException {
        Identity.requirePrivate(file, "passphrase file");
        String content = Files.readString(file, StandardCharsets.UTF_8);
        int end = content.indexOf('\n');
        String line = (end < 0 ? content : content.substring(0, end)).replace("\r", "");
        if (line.isEmpty()) throw new IOException("the passphrase file " + file + " is empty");
        return line.toCharArray();
    }

    /** From the file if one is given; otherwise asked on the terminal; otherwise an error. */
    public static char[] passphrase(Path fileOrNull) throws IOException {
        if (fileOrNull != null) return passphraseFrom(fileOrNull);
        Console console = System.console();
        if (console == null) {
            // Java asks only when both its input and its output are the terminal: piping the
            // output (to tee, say) is enough to stop it asking.
            throw new IOException("no passphrase for the server's key: add a passphrase-file line to the "
                    + "configuration (a file only this user can read), or start the server in a terminal "
                    + "without piping or redirecting its output, to be asked");
        }
        char[] typed = console.readPassword("Passphrase for the server's key: ");
        if (typed == null || typed.length == 0) throw new IOException("no passphrase was entered");
        return typed;
    }
}
