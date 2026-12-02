package portus.protocol.tls;

import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.X509ExtendedTrustManager;
import java.io.IOException;
import java.security.GeneralSecurityException;

/**
 * The one TLS configuration both sides use (ADR-0001): TLS 1.3 only, the JDK's default TLS 1.3
 * cipher suites, the Portus ALPN identifier, no resumption. There is nothing here to
 * choose and nothing is read from a configuration file.
 */
public final class Tls {
    /** The ALPN protocol identifier (docs/protocol.md, section 3). */
    public static final String ALPN = "portus";
    public static final String PROTOCOL = "TLSv1.3";

    static {
        // No session tickets in either direction: every connection is a full handshake, so a
        // key removed from the server's list can't come back in on a resumed session. These
        // properties are read once, when the JDK's TLS classes load, hence the static block.
        System.setProperty("jdk.tls.server.enableSessionTicketExtension", "false");
        System.setProperty("jdk.tls.client.enableSessionTicketExtension", "false");
    }

    private Tls() {
    }

    /** Call before anything else touches TLS, so the settings above are in place first. */
    public static void initialize() {
    }

    /** A context that presents {@code identity} and accepts whatever {@code trust} accepts. */
    public static SSLContext context(Identity identity, X509ExtendedTrustManager trust) throws IOException {
        try {
            SSLContext context = SSLContext.getInstance(PROTOCOL);
            context.init(identity == null ? null : identity.keyManagers(), new javax.net.ssl.TrustManager[]{trust}, null);
            return context;
        } catch (GeneralSecurityException e) {
            throw new IOException("TLS 1.3 is not available: " + e.getMessage(), e);
        }
    }

    /** TLS 1.3 and nothing older, and ALPN {@code portus} and nothing else. */
    public static SSLParameters parameters(SSLParameters parameters) {
        parameters.setProtocols(new String[]{PROTOCOL});
        parameters.setApplicationProtocols(new String[]{ALPN});
        return parameters;
    }

    /** Throws unless the finished handshake negotiated exactly what this project requires. */
    public static void requireNegotiated(SSLSocket socket) throws IOException {
        String protocol = socket.getSession().getProtocol();
        if (!PROTOCOL.equals(protocol)) throw new IOException("the connection negotiated " + protocol + ", not " + PROTOCOL);
        String alpn = socket.getApplicationProtocol();
        if (!ALPN.equals(alpn)) {
            throw new IOException("the peer did not select the protocol \"" + ALPN + "\""
                    + (alpn == null || alpn.isEmpty() ? "" : " (it selected \"" + alpn + "\")"));
        }
    }
}
