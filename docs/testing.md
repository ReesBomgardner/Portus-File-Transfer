# How Portus is tested

## The test suite

`make test` on macOS and Linux, `tools\windows\test.ps1` on Windows: about 200 tests, each
named for what it shows. They start real servers and clients over TLS on the machine running
them, and run on Linux, macOS and Windows on every push (`.github/workflows/test.yml`). A test
that can't run somewhere, such as the Windows junction tests on macOS, says so and why.

What the tests show is rejected:

| Rejected | Test |
|---|---|
| A byte changed on the wire | `TlsTest.aByteChangedOnTheWireIsRejected` |
| A replayed session | `TlsTest.aReplayedConnectionIsRejected` |
| A server whose key changed | `TlsTest.aChangedServerKeyIsRejectedBeforeAnythingIsSent` |
| A key the server doesn't know, or one revoked while connected | `TlsTest.anUnauthorizedKeyIsRefusedAndToldWhy`, `TlsTest.aRevokedKeyIsCutOffAndRefused` |
| A path into another device's share, or out of a share by a link or junction | `AuthorizationTest.eachUserSeesOnlyTheSharesGrantedToThem`, `ProtocolTest.noRequestFollowsALinkAtAnyLevel`, `ProtocolTest.noRequestEntersAJunctionAndADeleteLeavesItsTargetAlone` |
| An upload over a share's capacity | `AuthorizationTest.parallelUploadsNeverExceedTheCapacity` |
| A device removed in the app's sharing settings | `SharingTest.aRemovedDeviceIsCutOffWithinASecond` |

Every rule of the protocol specification is mapped to the test that checks it in
[conformance.md](conformance.md). The tests were also checked the other way, with
deliberate bugs put into the code one at a time ([conformance.md](conformance.md)).

## Checks with tools Portus didn't write

- **A second server, written from the specification alone** (`tools/reference-server/`, in
  Python). The Java client is tested against it (`make check-reference`), and it has its own
  tests. Where the two disagreed, the specification was made precise.
- **A second decoder and a Wireshark dissector**, also written from the specification
  (`tools/second-decoder/`, `tools/wireshark/`). `make check-decoders` compares the Java parser
  with the second decoder on 200,000 generated inputs.
- **Only TLS on the wire.** [tls-capture.pcap](tls-capture.pcap) is a capture of a session that
  listed a file named `SECRETNAME-12345`: every packet with data is a TLS record, and the name
  appears nowhere. `TlsTest.onlyTlsRecordsCrossTheWire` checks the same on every run.
- **TLS 1.3 only, checked with OpenSSL** (`openssl s_client`):

  | Case | Result |
  |---|---|
  | TLS 1.3 with an authorized key | Connected: `TLS_AES_256_GCM_SHA384`, Ed25519, X25519 |
  | TLS 1.2 | Refused (alert 70, protocol version) |
  | Another application protocol | Refused (alert 120, no application protocol) |
  | No client key | Refused (alert 116, certificate required) |

  `TlsTest.opensslSeesTls13OnlyAndNoResumption` repeats this wherever OpenSSL is installed.
  Scanners such as `testssl.sh` can't test this server: they can't present an authorized key,
  so their probes never get past the handshake.
- **Fuzzing with Jazzer**, with no crash or finding:

  | Target | Runs |
  |---|---|
  | The frame parser | 748,199,675 in 15 minutes |
  | The server's handling of requests, over TLS | 2,147,045 in 8 hours |
  | The client reading whatever a server sends | 32,260,415 in 1 hour, sharing the machine with the server target |

  `make test` runs each target briefly; `make fuzz` runs one for as long as you like
  ([tools/fuzz/README.md](../tools/fuzz/README.md)).
- **The attacks on RSA** described in [writeup-rsa.md](writeup-rsa.md) run as tests
  (`RsaAttacksTest`): each recovers the plaintext.

## Reproducing the evidence

```sh
make test check-reference check-decoders check-session
make fuzz JAZZER=~/jazzer/jazzer TARGET=FrameParserFuzzer FUZZ_ARGS="-max_total_time=900"
make docker-test docker-scan        # needs Docker
```

The capture: start a server with a share holding `SECRETNAME-12345`, capture its port with
`tcpdump`, list the share from a client, then
`tshark -r capture.pcap -Y 'tcp.len > 0 && !tls'` must print nothing and
`strings capture.pcap | grep SECRETNAME` must find nothing.

The OpenSSL matrix, with `me.pem` holding an authorized device's certificate and key:

```sh
openssl s_client -connect HOST:3443 -tls1_3 -alpn portus -cert me.pem -key me.pem   # connects
openssl s_client -connect HOST:3443 -tls1_2 -alpn portus -cert me.pem -key me.pem   # alert 70
openssl s_client -connect HOST:3443 -tls1_3 -alpn h2 -cert me.pem -key me.pem       # alert 120
openssl s_client -connect HOST:3443 -tls1_3 -alpn portus -ign_eof                   # alert 116
```

## Throughput

Measured on 1 December 2026 with [`tools/windows/bench.ps1`](../tools/windows/bench.ps1); every
time is in [the log](evidence/raw/2026-12-01-throughput-windows-client.tsv). A
MacBook Air (M3, macOS 27.2) served all three tools; a Windows 11 PC was the client. Both were
on Wi-Fi, the only network the Mac has. iperf3 measured the link at 9.2 Mbit/s (1.15 MB/s) from
the Mac to the PC and 18.4 Mbit/s (2.3 MB/s) back, with hundreds of retransmissions.

The files were one 64 MiB random file and 50 random files of 1 MiB. Each test ran once to warm
caches, then three times, interleaved with the other tools; the table gives the median in MB
(10^6 bytes) per second, with the slowest and fastest run in brackets. Portus and scp (OpenSSH
for Windows 9.5) were timed from outside, process start and handshake included. rsync 3.5.2 ran
in WSL on the PC and was timed inside it.

| | Portus | Portus, 4 connections | scp | rsync |
|---|---|---|---|---|
| Download, 64 MiB file | 1.25 (0.94–1.44) | | 1.24 (1.01–1.31) | 0.87 (0.77–1.17) |
| Download, 50 files | 1.18 (0.98–1.27) | 1.28 (1.09–1.32) | 0.97 (0.75–1.12) | 0.97 (0.84–1.04) |
| Upload, 64 MiB file | 1.13 (0.75–1.92) | | 1.17 (0.23–1.31) | 3.06 (1.83–3.29) |
| Upload, 50 files | 0.52 (0.18–1.17) | 1.69 (0.26–2.17) | 0.71 (0.62–0.76) | 3.21 (2.89–4.48) |

What this shows:

- **Downloads** run at the link's limit for all three tools. Portus is level with scp; the
  differences are smaller than the spread between runs of any one tool.
- **Uploads**: rsync is 2.6–2.7 times as fast as Portus and scp with the large file, which
  stay level with each other. rsync was the only one running in WSL, on Linux's network stack.
  One scp upload of the same file from WSL took 41 s (1.6 MB/s), between scp from Windows
  (57 s) and rsync (22 s), which suggests the stack accounts for part of the gap and rsync for
  the rest. That is one run on an unsteady link.
- **Many small files**: four connections are Portus's fastest way to upload them, since each
  file costs two round trips on its connection.
- **The link was unsteady.** Between 21:41 and 21:55 three uploads took 3–8 times as long as
  their other runs, which is where the widest brackets come from.

Without a network, over loopback on the same MacBook Air with
[`LoopbackThroughput`](../test/portus/LoopbackThroughput.java), Portus moved 512 MiB at
600–820 MB/s each way, TLS 1.3 and SHA-256 included: hundreds of times this link's speed, so
the program is not what limits it here.

## Not covered

- No independent security review.
- Throughput over a wired network.
- What the threat model accepts: [threat-model.md](threat-model.md), accepted risks.
