package portus.protocol.tls;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFileAttributeView;
import java.nio.file.attribute.PosixFilePermission;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.PublicKey;
import java.security.cert.X509Certificate;
import java.util.Base64;
import java.util.Collections;
import java.util.Set;

/**
 * One side's long-term key: an Ed25519 key pair in a passphrase-protected PKCS12 keystore, with
 * the self-signed certificate that carries the public key through a TLS handshake (ADR-0002).
 *
 * <p>The certificate is only a container. Nothing in this project trusts a certificate's names,
 * dates or signature chain; a peer is identified by the {@linkplain #fingerprint fingerprint}
 * of its public key and nothing else.
 */
public final class Identity {
    static final String ALIAS = "key";

    private final KeyStore keyStore;
    private final char[] passphrase;
    private final String fingerprint;

    private Identity(KeyStore keyStore, char[] passphrase, String fingerprint) {
        this.keyStore = keyStore;
        this.passphrase = passphrase;
        this.fingerprint = fingerprint;
    }

    /**
     * A new key that exists only in this process: never written anywhere, gone when the process
     * ends. For a server an application starts for itself and the client it connects with,
     * where a key on disk would only be something to steal.
     */
    public static Identity ephemeral(String name) throws IOException {
        try {
            java.security.KeyPair pair = java.security.KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
            X509Certificate certificate = SelfSigned.certificate(pair, name);
            // The keystore is the form TLS takes a key in. It stays in memory, so what locks it
            // protects nothing and is only what the API requires.
            char[] lock = new char[24];
            java.security.SecureRandom random = new java.security.SecureRandom();
            for (int i = 0; i < lock.length; i++) lock[i] = (char) ('a' + random.nextInt(26));
            KeyStore store = KeyStore.getInstance("PKCS12");
            store.load(null, null);
            store.setKeyEntry(ALIAS, pair.getPrivate(), lock, new java.security.cert.Certificate[]{certificate});
            Identity identity = new Identity(store, lock, fingerprint(pair.getPublic()));
            identity.keyManagers();
            return identity;
        } catch (GeneralSecurityException e) {
            throw new IOException("could not make a key: " + e.getMessage(), e);
        }
    }

    /**
     * Opens a keystore made by {@link Keygen}. Refuses one that other users of the machine can
     * read: the passphrase slows an attacker who has the file down, but the file's permissions
     * are what keep them from having it.
     */
    public static Identity load(Path keystore, char[] passphrase) throws IOException {
        requireKeyFile(keystore);
        requirePrivate(keystore, "key file");
        try (InputStream in = Files.newInputStream(keystore)) {
            KeyStore store = KeyStore.getInstance("PKCS12");
            store.load(in, passphrase);
            if (!(store.getCertificate(ALIAS) instanceof X509Certificate certificate) || !store.isKeyEntry(ALIAS)) {
                throw new IOException(keystore + " does not hold a key made by keygen");
            }
            Identity identity = new Identity(store, passphrase.clone(), fingerprint(certificate.getPublicKey()));
            identity.keyManagers(); // unlock now, so the passphrase need not be kept
            return identity;
        } catch (GeneralSecurityException e) {
            throw new IOException("could not open " + keystore + ": " + e.getMessage(), e);
        } catch (IOException e) {
            // KeyStore.load reports a wrong passphrase as an IOException wrapping UnrecoverableKeyException.
            if (e.getCause() instanceof java.security.UnrecoverableKeyException) {
                throw new IOException("wrong passphrase for " + keystore);
            }
            throw e;
        }
    }

    /**
     * Throws, saying what the file is instead, unless it looks like a key made by
     * {@link Keygen} (a PKCS#12 file: DER, version 3). Checked before the passphrase is asked
     * for, so that choosing the wrong file (the server's {@code authorized_keys}, a fingerprint
     * line, a certificate) is said plainly instead of as a passphrase or permission problem.
     * Reads at most the first 4 KiB.
     */
    public static void requireKeyFile(Path file) throws IOException {
        if (!Files.isRegularFile(file)) throw new IOException(file + " is not a file");
        byte[] head;
        try (InputStream in = Files.newInputStream(file)) {
            head = in.readNBytes(4096);
        }
        if (looksLikePkcs12(head)) return;
        String text = new String(head, java.nio.charset.StandardCharsets.UTF_8).strip();
        String name = file.getFileName().toString();
        String what;
        if (text.startsWith("SHA256:") || text.startsWith("#") || name.equals("authorized_keys")) {
            what = "is a list of keys a server lets in (authorized_keys), not your key";
        } else if (text.startsWith("-----BEGIN")) {
            what = "is a PEM file, not a key made by keygen";
        } else if (name.endsWith(".pub")) {
            what = "is a public key, not your key";
        } else {
            what = "is not a key made by keygen";
        }
        throw new IOException(file + " " + what + ". Choose your own key: the .p12 file keygen made (for example me.p12)");
    }

    /** DER SEQUENCE, then (after its length) INTEGER 3: the start of every PKCS#12 file. */
    private static boolean looksLikePkcs12(byte[] head) {
        if (head.length < 7 || (head[0] & 0xff) != 0x30) return false;
        int at = 1;
        int first = head[at++] & 0xff;
        if (first > 0x80) at += first - 0x80; // long form: that many length bytes follow
        else if (first == 0x80) return false;  // indefinite length: not what keygen writes
        return at + 2 < head.length && head[at] == 0x02 && head[at + 1] == 0x01 && head[at + 2] == 0x03;
    }

    /**
     * Throws unless only the file's owner can read it. With POSIX permissions, no group or other
     * bit may be set. On Windows, the file's access list may give read or write access only to
     * its owner, the account running this program, SYSTEM and Administrators
     * ({@link #othersWithAccess}). The account running the program counts because a file made
     * from an Administrator window is owned by Administrators, not by the person who made it.
     */
    public static void requirePrivate(Path file, String what) throws IOException {
        PosixFileAttributeView view = Files.getFileAttributeView(file, PosixFileAttributeView.class);
        if (view != null) {
            Set<PosixFilePermission> permissions = view.readAttributes().permissions();
            Set<PosixFilePermission> others = Set.of(PosixFilePermission.GROUP_READ, PosixFilePermission.GROUP_WRITE,
                    PosixFilePermission.OTHERS_READ, PosixFilePermission.OTHERS_WRITE);
            if (!Collections.disjoint(permissions, others)) {
                throw new IOException("the " + what + " " + file + " can be read or changed by other users. "
                        + "Make it private first: chmod 600 " + file);
            }
            return;
        }
        java.nio.file.attribute.AclFileAttributeView acl = Files.getFileAttributeView(file, java.nio.file.attribute.AclFileAttributeView.class);
        if (acl == null) return; // neither kind of permission to check
        java.nio.file.attribute.UserPrincipal owner = acl.getOwner();
        java.nio.file.attribute.UserPrincipal self = runningAs(file);
        String others = othersWithAccess(owner, self, acl.getAcl());
        if (others != null) {
            java.nio.file.attribute.UserPrincipal keep = self != null ? self : owner;
            throw new IOException("the " + what + " " + file + " can be read or changed by " + others + ". "
                    + "Make it private first: icacls \"" + file + "\" /inheritance:r /grant:r \"" + keep.getName() + ":F\"");
        }
    }

    /** The account this program runs as, as the file's system names it; null if it can't be looked up. */
    private static java.nio.file.attribute.UserPrincipal runningAs(Path file) {
        try {
            return file.getFileSystem().getUserPrincipalLookupService().lookupPrincipalByName(System.getProperty("user.name"));
        } catch (IOException | UnsupportedOperationException e) {
            return null;
        }
    }

    /** {@link #othersWithAccess(java.nio.file.attribute.UserPrincipal, java.nio.file.attribute.UserPrincipal, java.util.List)} with no account running the program. */
    public static String othersWithAccess(java.nio.file.attribute.UserPrincipal owner, java.util.List<java.nio.file.attribute.AclEntry> entries) {
        return othersWithAccess(owner, null, entries);
    }

    /**
     * Who, other than {@code owner}, {@code self} (the account running the program, or null),
     * SYSTEM and Administrators, a Windows access list lets read or change a file; null if nobody. Entries that only pass to a folder's children don't
     * count. SYSTEM and Administrators are matched by their English names, which is what an
     * English Windows reports.
     */
    public static String othersWithAccess(java.nio.file.attribute.UserPrincipal owner, java.nio.file.attribute.UserPrincipal self,
                                          java.util.List<java.nio.file.attribute.AclEntry> entries) {
        Set<java.nio.file.attribute.AclEntryPermission> reach = java.util.EnumSet.of(
                java.nio.file.attribute.AclEntryPermission.READ_DATA,
                java.nio.file.attribute.AclEntryPermission.WRITE_DATA,
                java.nio.file.attribute.AclEntryPermission.APPEND_DATA);
        java.util.List<String> names = new java.util.ArrayList<>();
        for (java.nio.file.attribute.AclEntry entry : entries) {
            if (entry.type() != java.nio.file.attribute.AclEntryType.ALLOW) continue;
            if (entry.flags().contains(java.nio.file.attribute.AclEntryFlag.INHERIT_ONLY)) continue;
            if (Collections.disjoint(entry.permissions(), reach)) continue;
            java.nio.file.attribute.UserPrincipal who = entry.principal();
            String name = who.getName();
            String upper = name.toUpperCase(java.util.Locale.ROOT);
            if (who.equals(owner) || who.equals(self) || upper.equals("NT AUTHORITY\\SYSTEM") || upper.equals("BUILTIN\\ADMINISTRATORS")) continue;
            if (!names.contains(name)) names.add(name);
        }
        return names.isEmpty() ? null : String.join(", ", names);
    }

    /**
     * Makes a file readable and writable by its owner alone: mode 600 with POSIX permissions; on
     * Windows an access list with only the owner and, when another account owns the file (one
     * made from an Administrator window), the account running this program. Does nothing where
     * there is neither.
     */
    public static void makePrivate(Path file) throws IOException {
        PosixFileAttributeView posix = Files.getFileAttributeView(file, PosixFileAttributeView.class);
        if (posix != null) {
            posix.setPermissions(java.nio.file.attribute.PosixFilePermissions.fromString("rw-------"));
            return;
        }
        java.nio.file.attribute.AclFileAttributeView acl = Files.getFileAttributeView(file, java.nio.file.attribute.AclFileAttributeView.class);
        if (acl == null) return;
        java.util.List<java.nio.file.attribute.AclEntry> entries = new java.util.ArrayList<>();
        java.nio.file.attribute.UserPrincipal owner = acl.getOwner();
        java.nio.file.attribute.UserPrincipal self = runningAs(file);
        for (java.nio.file.attribute.UserPrincipal who : self == null || self.equals(owner) ? java.util.List.of(owner) : java.util.List.of(owner, self)) {
            entries.add(java.nio.file.attribute.AclEntry.newBuilder()
                    .setType(java.nio.file.attribute.AclEntryType.ALLOW)
                    .setPrincipal(who)
                    .setPermissions(java.util.EnumSet.allOf(java.nio.file.attribute.AclEntryPermission.class))
                    .build());
        }
        acl.setAcl(entries);
    }

    /** How a key is named everywhere: "SHA256:" and the unpadded base64 of the SHA-256 of its encoded public key. */
    public static String fingerprint(PublicKey key) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(key.getEncoded()); // SubjectPublicKeyInfo
            return "SHA256:" + Base64.getEncoder().withoutPadding().encodeToString(digest);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    public String fingerprint() {
        return fingerprint;
    }

    private javax.net.ssl.KeyManager[] keyManagers;

    /** The key in the form TLS wants it. Unlocked once: each unlock costs the full PBKDF2 work. */
    synchronized javax.net.ssl.KeyManager[] keyManagers() throws IOException {
        if (keyManagers == null) {
            try {
                javax.net.ssl.KeyManagerFactory factory =
                        javax.net.ssl.KeyManagerFactory.getInstance(javax.net.ssl.KeyManagerFactory.getDefaultAlgorithm());
                factory.init(keyStore, passphrase);
                keyManagers = factory.getKeyManagers();
                java.util.Arrays.fill(passphrase, '\0');
            } catch (GeneralSecurityException e) {
                throw new IOException("could not use the key: " + e.getMessage(), e);
            }
        }
        return keyManagers;
    }
}
