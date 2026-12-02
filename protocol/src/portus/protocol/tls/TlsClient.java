package portus.protocol.tls;

import portus.protocol.FrameTap;
import portus.protocol.RequestFailedException;
import portus.protocol.Client;

import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.X509ExtendedTrustManager;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;

/**
 * Opens a Portus connection over TLS 1.3 as a client (ADR-0002).
 *
 * <p>The server is identified by the fingerprint of its key, never by its certificate's names or
 * dates. The first time a server is seen, {@link FirstContact} decides whether to accept its
 * fingerprint; after that a different fingerprint ends the connection before any request is
 * sent, and there is no way to continue anyway.
 */
public final class TlsClient {

    /** Asked once per server, the first time it is seen. */
    public interface FirstContact {
        /** True to accept and remember {@code fingerprint} as the key of {@code host:port}. */
        boolean accept(String host, int port, String fingerprint);
    }

    /** The server presented a different key from the one recorded for it. */
    public static final class ServerKeyChangedException extends IOException {
        public final String expected;
        public final String presented;

        ServerKeyChangedException(String host, int port, String expected, String presented, KnownServers known, int line) {
            super("THE KEY OF " + host + ":" + port + " HAS CHANGED. Someone may be intercepting this connection, "
                    + "or the server's key was replaced.\n"
                    + "  recorded:  " + expected + "\n"
                    + "  presented: " + presented + "\n"
                    + "Nothing was sent. " + (known.file() == null ? "" : "If the key was replaced on purpose, confirm the new fingerprint with the ")
                    + (known.file() == null
                    ? "The recorded key is held in " + known.describe() + ": there is nothing to edit, and nothing else may answer there."
                    : "server's administrator, then remove line " + line + " of " + known.file() + " and connect again."));
            this.expected = expected;
            this.presented = presented;
        }
    }

    /** The server's key was shown for the first time and not accepted. */
    public static final class ServerNotAcceptedException extends IOException {
        public final String presented;

        ServerNotAcceptedException(String host, int port, String presented) {
            super("the key of " + host + ":" + port + " (" + presented + ") was not accepted; nothing was sent");
            this.presented = presented;
        }
    }

    /** The connection failed between the TLS handshake and HELLO_OK: the server refused this client's key. */
    public static final class KeyNotAcceptedException extends IOException {
        public final String fingerprint;

        KeyNotAcceptedException(String host, int port, String fingerprint, IOException cause) {
            super(host + ":" + port + " did not accept this key. Ask the server's administrator to add its "
                    + "fingerprint to the server's list of authorized keys:\n  " + fingerprint, cause);
            this.fingerprint = fingerprint;
        }
    }

    /** An answer to the first-contact question slower than this may have outlasted the server's handshake limit. */
    static final long SLOW_ANSWER_MS = 1_000;

    private TlsClient() {
    }

    public static Client connect(String host, int port, Identity identity, KnownServers known,
                                   FirstContact firstContact, int timeoutMs) throws IOException {
        return connect(host, port, identity, known, firstContact, timeoutMs, FrameTap.NONE);
    }

    /**
     * As above, with the connection's frames shown to {@code tap} (a developer's inspector).
     *
     * <p>The first-contact question is asked during the handshake, and the server ends a
     * handshake that takes longer than its limit (10 s by default): comparing a fingerprint
     * character by character takes longer. So when the key was just accepted and that
     * connection failed, the key is already remembered and the client connects once more,
     * without asking. If the server does refuse this client's key, the second attempt says so.
     * Only after an answer that took a while ({@link #SLOW_ANSWER_MS}): an immediate one can't
     * have outlasted the server, and each failed handshake counts towards a ban.
     */
    public static Client connect(String host, int port, Identity identity, KnownServers known,
                                   FirstContact firstContact, int timeoutMs, FrameTap tap) throws IOException {
        Pin pin = new Pin(host, port, known, firstContact);
        try {
            return attempt(host, port, identity, timeoutMs, tap, pin);
        } catch (ServerNotAcceptedException | ServerKeyChangedException refused) {
            throw refused;
        } catch (IOException e) {
            if (!pin.accepted || pin.askedForMs < SLOW_ANSWER_MS) throw e;
            return attempt(host, port, identity, timeoutMs, tap, new Pin(host, port, known, null));
        }
    }

    private static Client attempt(String host, int port, Identity identity, int timeoutMs, FrameTap tap, Pin pin) throws IOException {
        Socket plain = new Socket();
        SSLSocket socket = null;
        try {
            plain.connect(new InetSocketAddress(host, port), timeoutMs);
            plain.setSoTimeout(timeoutMs);
            // Requests are small writes answered by small writes. Left on, Nagle's algorithm holds
            // each one back until the other side's delayed ACK arrives: tens of milliseconds a request.
            plain.setTcpNoDelay(true);
            socket = (SSLSocket) Tls.context(identity, pin).getSocketFactory().createSocket(plain, host, port, true);
            socket.setSSLParameters(Tls.parameters(socket.getSSLParameters()));
            try {
                socket.startHandshake();
            } catch (IOException e) {
                if (pin.failure != null) throw pin.failure; // the reason, not the alert it caused
                // The server's key was accepted and the handshake still failed: the client's
                // last messages (its key and proof) can meet a server that has already refused
                // the key and closed. The same event as the case handled below, seen earlier.
                if (pin.checked) throw new KeyNotAcceptedException(host, port, identity.fingerprint(), e);
                throw e;
            }
            if (!pin.checked) throw new IOException("the server presented no key");
            Tls.requireNegotiated(socket);
        } catch (IOException e) {
            if (socket != null) socket.close();
            plain.close();
            throw e;
        }
        try {
            return new Client(socket.getInputStream(), socket.getOutputStream(), socket, tap);
        } catch (RequestFailedException e) {
            socket.close();
            throw e; // the server answered, so it accepted the key and said why it won't continue
        } catch (IOException e) {
            // TLS 1.3 reports a refused client key only after the client's handshake is over:
            // it arrives as a failure of the first write or read (specification, section 3).
            socket.close();
            throw new KeyNotAcceptedException(host, port, identity.fingerprint(), e);
        }
    }

    /** Accepts exactly the recorded key, or asks about a key never seen before. */
    private static final class Pin extends X509ExtendedTrustManager {
        private final String host;
        private final int port;
        private final KnownServers known;
        private final FirstContact firstContact;
        IOException failure;
        boolean checked;
        /** True once the user accepted a key never seen before, on this attempt. */
        boolean accepted;
        /** How long the first-contact question took to answer. */
        long askedForMs;

        Pin(String host, int port, KnownServers known, FirstContact firstContact) {
            this.host = host;
            this.port = port;
            this.known = known;
            this.firstContact = firstContact;
        }

        private void check(X509Certificate[] chain) throws CertificateException {
            if (chain == null || chain.length == 0) throw new CertificateException("no certificate");
            // TLS itself proves the server holds the private key (CertificateVerify). The
            // certificate's signature, names and dates are deliberately not looked at.
            String presented = Identity.fingerprint(chain[0].getPublicKey());
            try {
                String expected = known.fingerprintOf(host, port);
                if (expected == null) {
                    long asking = System.nanoTime();
                    boolean yes = firstContact != null && firstContact.accept(host, port, presented);
                    askedForMs = (System.nanoTime() - asking) / 1_000_000L;
                    if (!yes) {
                        failure = new ServerNotAcceptedException(host, port, presented);
                    } else {
                        known.remember(host, port, presented);
                        accepted = true;
                    }
                } else if (!expected.equals(presented)) {
                    failure = new ServerKeyChangedException(host, port, expected, presented, known, known.lineOf(host, port));
                }
            } catch (IOException e) {
                failure = e;
            }
            if (failure != null) throw new CertificateException(failure.getMessage());
            checked = true;
        }

        @Override
        public void checkServerTrusted(X509Certificate[] chain, String authType, Socket socket) throws CertificateException {
            check(chain);
        }

        @Override
        public void checkServerTrusted(X509Certificate[] chain, String authType, SSLEngine engine) throws CertificateException {
            check(chain);
        }

        @Override
        public void checkServerTrusted(X509Certificate[] chain, String authType) throws CertificateException {
            check(chain);
        }

        @Override
        public void checkClientTrusted(X509Certificate[] chain, String authType, Socket socket) throws CertificateException {
            throw new CertificateException("this is a client");
        }

        @Override
        public void checkClientTrusted(X509Certificate[] chain, String authType, SSLEngine engine) throws CertificateException {
            throw new CertificateException("this is a client");
        }

        @Override
        public void checkClientTrusted(X509Certificate[] chain, String authType) throws CertificateException {
            throw new CertificateException("this is a client");
        }

        @Override
        public X509Certificate[] getAcceptedIssuers() {
            return new X509Certificate[0];
        }
    }
}
