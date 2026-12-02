package portus.cli;

import portus.protocol.SafeText;
import portus.protocol.tls.TlsClient;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.PrintStream;

/**
 * Asks the person at the terminal whether to accept a server seen for the first time, the way
 * {@code ssh} does: it shows the fingerprint and takes nothing but the whole word "yes".
 */
public final class ConsolePrompt implements TlsClient.FirstContact {
    private final BufferedReader in;
    private final PrintStream out;

    public ConsolePrompt(BufferedReader in, PrintStream out) {
        this.in = in;
        this.out = out;
    }

    @Override
    public boolean accept(String host, int port, String fingerprint) {
        out.println("This is the first connection to " + SafeText.escape(host) + ":" + port + ".");
        out.println("Its key fingerprint is:");
        out.println("  " + fingerprint);
        out.println("The server prints its fingerprint when it starts. If the two differ, answer no:");
        out.println("someone else is answering at that address.");
        while (true) {
            out.print("Accept this key and remember it? (yes/no) ");
            out.flush();
            String answer;
            try {
                answer = in.readLine();
            } catch (IOException e) {
                return false;
            }
            if (answer == null) return false;
            answer = answer.strip();
            if (answer.equals("yes")) return true;
            if (answer.equals("no")) return false;
            out.println("Please type yes or no.");
        }
    }
}
