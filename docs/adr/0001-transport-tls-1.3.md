# ADR-0001: Transport security is TLS 1.3, and only TLS 1.3

- Status: Accepted
- Threats: S2, T1, T2, I1 in [threat-model.md](../threat-model.md)

## Context

An on-path attacker on a home or shared network can read every name and byte of an unprotected
session, alter them, and pose as the server. Whatever protects the connection must also carry
the key-based identity of ADR-0002, must be checkable with tools this project didn't write
(OpenSSL, Wireshark), and must not hand users cryptographic choices.

## Decision

1. All traffic runs inside TLS 1.3. TLS 1.2 and below are disabled, not deprioritized:
   `setEnabledProtocols({"TLSv1.3"})` on both sides.
2. Cipher suites, groups and signature schemes are the JDK's TLS 1.3 defaults, fixed in code and
   absent from every configuration file and screen.
3. There is no unencrypted listener and no in-band upgrade (STARTTLS-style).
4. TLS terminates in the server process, not in a proxy, so the verified client key (ADR-0002)
   reaches the authorization code (ADR-0003) without a trust hop.
5. **`SSLSocket`, not `SSLEngine`.** Each connection is a blocking socket on its own virtual
   thread. `SSLEngine`'s advantage is non-blocking I/O, which this design doesn't use; its cost is
   a hand-written handshake, wrap and unwrap state machine with buffer management, the usual
   source of TLS integration bugs. `SSLSocket` on virtual threads gives the same concurrency with
   less to get wrong.
6. **Session resumption is off.** In JSSE `SSLSessionContext.setSessionCacheSize(0)` means
   *unlimited*, not disabled, so it is not used. The server disables stateless tickets
   (`jdk.tls.server.enableSessionTicketExtension=false`) and invalidates each session after its
   handshake, so every connection is a full handshake with the client key checked again. JSSE
   implements no 0-RTT early data, so early-data replay can't arise.
7. The ALPN identifier `portus` is required; a peer that offers anything else is refused in the
   handshake.

## Options considered

| Option | Why not |
|---|---|
| **TLS 1.3 in-process** | Chosen |
| TLS 1.2 as a fallback | Adds RSA key exchange, CBC suites and renegotiation for no client that needs them: both ends ship together. |
| Noise (`Noise_XX`) | A cleaner key model, but no JDK implementation (a crypto dependency) and no standard tooling to check it. |
| SSH / SFTP (Apache MINA SSHD) | Mature, but replaces this project's protocol rather than securing it, with a large dependency. |
| Own key exchange with AES-GCM | Composing primitives into a protocol is how nonce reuse, missing transcript binding and downgrades happen. TLS 1.3 is that composition, analyzed. |
| QUIC | No QUIC in the JDK 21 standard library, and UDP adds NAT and firewall cases for nothing in a bulk-transfer tool. |
| External tunnel (stunnel, WireGuard, a reverse proxy) | The server would see the tunnel, not the client's key, so per-device authorization couldn't trust it. |

## Consequences

- On the wire there are only TLS records: the handshake, then `application_data`.
- Encryption hides contents and names, not sizes and timing (I5, accepted).
- The inspector shows frames above TLS, as the client wrote and read them; raw bytes on the
  wire are no longer interesting.
- Generic scanners such as `testssl.sh` can't grade the server: they offer neither the ALPN
  identifier nor an authorized key, so their probes stop at the refusal. The `openssl s_client`
  matrix in [testing.md](../testing.md) is the TLS evidence instead.

## Verification

- A capture of a session shows only TLS records, and a known file name appears nowhere
  (`TlsTest.onlyTlsRecordsCrossTheWire`, and `docs/tls-capture.pcap`).
- `openssl s_client`: TLS 1.3 with an authorized key connects; TLS 1.2, another ALPN identifier
  and no client key are refused (`TlsTest.opensslSeesTls13OnlyAndNoResumption`).
- A byte flipped in a TLS record is rejected (`TlsTest.aByteChangedOnTheWireIsRejected`).
- A recorded connection replayed against the server fails (`TlsTest.aReplayedConnectionIsRejected`).
