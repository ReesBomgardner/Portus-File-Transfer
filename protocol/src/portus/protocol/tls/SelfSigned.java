package portus.protocol.tls;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;

/**
 * Writes the self-signed X.509 certificate that carries an Ed25519 public key through a TLS
 * handshake, for a key that exists only in memory.
 *
 * <p>The JDK can read certificates but has no public way to make one; {@link Keygen} uses
 * {@code keytool}, which only writes files. This is the encoding done by hand: RFC 5280's
 * {@code Certificate}, version 1, in DER (X.690). It is an encoder and nothing else. The one
 * cryptographic operation, the signature, is the JDK's; the result is read back by the JDK's own
 * parser and its signature verified before it is returned, so a mistake here is an exception
 * at once and never a certificate that is wrong. The certificate is only a container
 * (ADR-0002): nothing trusts its name or dates, which is why they can be fixed values.
 */
final class SelfSigned {
    private SelfSigned() {
    }

    private static final byte[] ED25519 = {0x06, 0x03, 0x2B, 0x65, 0x70};       // OID 1.3.101.112
    private static final byte[] COMMON_NAME = {0x06, 0x03, 0x55, 0x04, 0x03};   // OID 2.5.4.3

    static X509Certificate certificate(KeyPair pair, String name) throws GeneralSecurityException {
        if (!name.matches("[A-Za-z0-9 ._-]{1,64}")) throw new IllegalArgumentException("not a name for a certificate: " + name);
        byte[] algorithm = sequence(ED25519);
        byte[] who = sequence(set(sequence(COMMON_NAME, tagged(0x0C, name.getBytes(StandardCharsets.UTF_8)))));
        byte[] serial = new byte[16];
        new SecureRandom().nextBytes(serial);
        serial[0] = (byte) ((serial[0] & 0x7F) | 0x40); // positive, and never a leading zero byte
        byte[] validity = sequence(
                tagged(0x18, "20000101000000Z".getBytes(StandardCharsets.US_ASCII)),    // GeneralizedTime
                tagged(0x18, "99991231235959Z".getBytes(StandardCharsets.US_ASCII)));   // RFC 5280: no expiry
        byte[] toBeSigned = sequence(tagged(0x02, serial), algorithm, who, validity, who, pair.getPublic().getEncoded());
        Signature signer = Signature.getInstance("Ed25519");
        signer.initSign(pair.getPrivate());
        signer.update(toBeSigned);
        byte[] signature = signer.sign();
        byte[] bits = new byte[signature.length + 1]; // a BIT STRING begins with its count of unused bits: 0
        System.arraycopy(signature, 0, bits, 1, signature.length);
        byte[] der = sequence(toBeSigned, algorithm, tagged(0x03, bits));

        X509Certificate certificate = (X509Certificate) CertificateFactory.getInstance("X.509")
                .generateCertificate(new ByteArrayInputStream(der));
        certificate.verify(pair.getPublic());
        if (!java.util.Arrays.equals(certificate.getPublicKey().getEncoded(), pair.getPublic().getEncoded())) {
            throw new GeneralSecurityException("the certificate does not carry the key it was made for");
        }
        return certificate;
    }

    private static byte[] sequence(byte[]... parts) {
        return tagged(0x30, concat(parts));
    }

    private static byte[] set(byte[]... parts) {
        return tagged(0x31, concat(parts));
    }

    private static byte[] concat(byte[]... parts) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        for (byte[] part : parts) out.writeBytes(part);
        return out.toByteArray();
    }

    /** Tag, length in DER's shortest form, content. */
    private static byte[] tagged(int tag, byte[] content) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.write(tag);
        int length = content.length;
        if (length < 0x80) {
            out.write(length);
        } else if (length < 0x100) {
            out.write(0x81);
            out.write(length);
        } else if (length < 0x10000) {
            out.write(0x82);
            out.write(length >>> 8);
            out.write(length);
        } else {
            throw new IllegalArgumentException("too long for this encoder: " + length);
        }
        out.writeBytes(content);
        return out.toByteArray();
    }
}
