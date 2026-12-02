# ADR-0002: Identity is keys only: a pinned server key and Ed25519 device keys

- Status: Accepted
- Threats: S1–S4, R1, I2, D2, D6 in [threat-model.md](../threat-model.md)
- Depends on: ADR-0001

## Context

The server must know which device is connected, the device must know which server it reached,
and loopback is not a trust boundary on a machine with more than one user. Without identity
there is nothing to authorize (ADR-0003) and nothing to attribute in the audit log. Passwords
are out of scope; revocation and throttling of failed handshakes are required.

## Decision

**Server identity: trust on first use, then pinned.**

1. The server has one long-term Ed25519 key. Clients identify it by the SHA-256 of its
   SubjectPublicKeyInfo (the fingerprint), never by certificate names or dates. The format is
   `SHA256:` and unpadded base64, as `ssh-keygen -l` prints it.
2. On the first connection to `host:port` the client shows the fingerprint and asks, SSH-style;
   only an accepted key is recorded in `~/.config/portus/known_servers`. The server prints its
   fingerprint when it starts, so the two can be compared, and a pairing code
   (`portus://HOST:PORT#SHA256:…`) that records the key without asking. A non-interactive
   client with no recorded key refuses unless given `--expect-fingerprint` or a pairing code.
3. On every later connection a different key ends the connection before any request is sent,
   with both fingerprints in the message. There is no "connect anyway".
4. The key is replaced on purpose only (Sharing ▸ Server key ▸ Replace… in the app, or
   `portus-keygen`), and each device then accepts the new key deliberately, after removing the
   old one (× in the app's server list, or `portus --forget HOST PORT`).

**Device identity: Ed25519 keys on an allow-list.**

5. Each device has an Ed25519 key. The server's `authorized_keys` is a plain file, one line per
   device: `SHA256:` and exactly 43 base64 characters, then a name. Any other line is an alert
   and an audit entry, never silently ignored. The file is re-read on every connection.
6. Removing a device's line revokes it: the server checks the file once a second and closes
   that key's open connections, transfers included.
7. **Mutual TLS.** Both sides present a self-signed certificate that only carries their key;
   trust comes from the fingerprint checks, in custom `X509TrustManager`s, never from a CA. An
   unauthorized peer is refused inside the handshake, before any protocol byte is parsed.
8. **Throttling, per source** (an IPv4 address or an IPv6 /64):
   - 5 failed handshakes within 60 s ban the source for 60 s; each further ban doubles, up to an
     hour; a source with no failure for 24 hours starts over;
   - at most 8 connections per source and 64 in all may be unidentified at once; more are closed
     before the handshake;
   - a banned source is closed without a handshake and logged once per ban.
   The state is in memory and starts over when the server does.

**Keys at rest.**

9. Private keys are passphrase-protected PKCS12 keystores made with the JDK's `keytool`. No
   custom encryption.
10. The server's passphrase comes from a file (a Docker secret in the image) or, run by hand,
    from a prompt with no echo. Never from an environment variable or the command line. The
    server refuses to start if the passphrase file or the keystore can be read by anyone but its
    owner, and says how to fix it (`chmod 600`, or `icacls` on Windows).
11. Every keystore Portus makes uses 600,000 PBKDF2-HMAC-SHA256 iterations, OWASP's figure. All
    three PKCS12 counts must be raised (`keyPbeIterationCount`, `certPbeIterationCount` and
    `macIterationCount`): each is a separate way to test a guess, and an attacker uses the
    cheapest. PBKDF2 is not memory-hard, so file permissions are the first protection and the
    work factor the second.

## Options considered

| Option | Why not |
|---|---|
| **Trust on first use, then pinned** | Chosen for the server |
| A public CA (Let's Encrypt) | Needs a public DNS name and renewal; a home server has neither. |
| A private CA run by the user | Issuance and revocation lists for one server, for the same guarantee pinning gives after first contact. |
| **Mutual TLS with Ed25519 certificates** | Chosen for devices |
| TLS for the server, then a signed challenge from the device | Binding the signature to the TLS session needs keying-material exporters, which the JDK has only from version 25; on 21 the signature would not be bound to the channel, and unauthenticated peers would reach the frame parser. |
| Reusing SSH keys | Cross-protocol key reuse. The familiar line format is kept, not the keys. |
| Passwords, PAKE, bearer tokens | Out of scope; tokens are replayable secrets stored on the server. |

## Consequences

- Every server component below the handshake receives a verified device name, never an address.
  Loopback gets no exemption.
- The workbench's bundled server runs on a port of its own with keys that exist only in memory,
  so another program on the machine can neither take its place nor connect to it.
- TLS 1.3 reports a refused client key only after the client believes the handshake finished, so
  the client turns that into "this server does not accept your key".
- Key files are the thing to protect: the setup guide says so, and the server checks.

## Verification

- A changed server key is refused before anything is sent, with both fingerprints
  (`TlsTest.aChangedServerKeyIsRejectedBeforeAnythingIsSent`).
- An unknown key is refused and told why; a revoked key is cut off within a second and refused
  afterwards (`TlsTest.anUnauthorizedKeyIsRefusedAndToldWhy`, `TlsTest.aRevokedKeyIsCutOffAndRefused`).
- The throttle's numbers, with an injected clock (`TlsTest`).
- `openssl pkcs12 -info` on a keystore made by `portus-keygen` prints `Iteration 600000` for the
  MAC, the key bag and the certificate bag.
- The server refuses a passphrase file or keystore that others can read (`DaemonTest`, `DockerTest`).
