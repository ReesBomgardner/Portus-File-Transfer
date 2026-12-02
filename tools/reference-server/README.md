# Strict reference server

`server.py` is a server for the protocol in `docs/protocol.md`, written from that document alone.
It also judges the client it talks to. Python 3.9+, standard library only, one file.

## Run

```
python3 server.py --port 0 --plain --user tester \
        --share files=/tmp/files --share pub=/tmp/pub:ro \
        --capacity files=1000000 --record violations.txt
```

The first line on stdout is `LISTENING <port>`.

| Option | Meaning |
|---|---|
| `--port N` | 0 picks a free port |
| `--share NAME=DIR[:ro]` | repeatable; read-write unless `:ro` |
| `--capacity NAME=BYTES` | share capacity (7.2); 0 or absent = none |
| `--record FILE` | append every `VIOLATION` and `NOTE` line, flushed per line |
| `--plain --user NAME` | plaintext TCP on loopback, every connection is NAME. For tests: the document says a conforming server has no such mode |
| `--tls --cert PEM --key PEM --authorized FILE --client-certs PEM` | TLS 1.3, see below |
| `--max-file-size BYTES` | announced in `HELLO_OK`; default 1 GiB |
| `--idle-seconds N` | announced in `HELLO_OK`; default 300 |
| `--max-name-bytes N` | announced in `HELLO_OK`; 255–1024, default 255 |
| `--hello-seconds`, `--frame-seconds`, `--stall-seconds`, `--min-rate` (bytes/s), `--rate-window`, `--max-connections` | the other limits of section 9; defaults 10, 10, 30, 262144, 120, 8 |
| `--partial-seconds N` | how long an interrupted upload is kept for resume; default 3600 |
| `--misbehave KIND` | repeatable, see below |
| `--quiet` | no `LOG` lines |

Every share is granted to every user. `--host` changes the listening address (`--plain` refuses
anything but loopback).

Output:

- stdout: `LISTENING <port>`, then `VIOLATION ...` and `NOTE ...` lines.
- stderr: `LOG ...` lines. This is the server log the document requires: every `ERROR` sent and
  every silent close with its reason (8 rule 5), every hidden file name (5.1 rule 11), plus
  connection open/closed. Text from the peer or the disk is escaped.

Line format: `VIOLATION kind=<kind> section=<section> conn=<n> user=<name> detail=<text>`.

## TLS mode

```
python3 server.py --port 4433 --tls --cert server.pem --key server.key \
        --authorized authorized.txt --client-certs clients.pem --share files=/srv/files
```

What it does: TLS 1.3 only; ALPN list is `portus`; a client certificate is required; no session
tickets are issued, so nothing can be resumed, and 0-RTT is not enabled; the handshake finishes
before any protocol byte is read; the key is looked up in `--authorized` and the user becomes the
principal; the file is re-read when it changes, and a connected client whose key was removed gets
`ACCESS_REVOKED` within a second, whether or not it sends anything (section 7).

`--authorized`: one `fingerprint user` per line, `#` for comments. A fingerprint is `SHA256:` and
the 43 characters of unpadded base64 of the SHA-256 of the certificate's DER SubjectPublicKeyInfo
(section 3, item 8). One rule of section 3, item 2 is not followed: only the key should count, but
Python's `ssl` also refuses a listed certificate whose dates have passed. A line in any other
form is reported in the log and authorizes nobody.

What the standard library cannot do:

- **Accept a self-signed client certificate it has not been given.** Python's `ssl` has no hook
  to accept any certificate and decide by key afterwards. So `--client-certs PEM` must hold the
  client certificates (or a CA that signed them). A client whose certificate is not in it fails
  the TLS handshake; one that is in it but not in `--authorized` is closed straight after the
  handshake. Without `--client-certs` every client is refused.
- **Abort the handshake when `portus` is not selected** (3 item 4). Python completes the handshake
  without ALPN; the server then closes before reading anything and records `alpn-not-portus`.
- **See the client's ALPN list**, so a client offering `portus` plus other identifiers passes.
- Expiry and other X.509 checks are OpenSSL's, not "keys only".
- Whatever cipher or signature restrictions ADR-0001 sets are not applied (not available to me).

The Python that ships with macOS is built on LibreSSL without TLS 1.3; there `--tls` exits with a
message and `--plain` works. A Python from python.org or Homebrew has TLS 1.3.

## What it checks about clients

`VIOLATION` — the client broke a MUST or MUST NOT, or did what no conforming client does. The
server still answers as the document requires (shown in the third column).

| kind | section | answer |
|---|---|---|
| `first-frame-not-hello` | 6.1 r1 | silent close |
| `hello-bad-length` | 6.1 r2 | silent close |
| `hello-bad-magic` | 6.1 r1 | silent close |
| `hello-versions-reversed` | 6.1 r1 | `MALFORMED_FRAME` |
| `frame-too-large` | 4 r1 | `FRAME_TOO_LARGE` |
| `undefined-frame-type` | 4 r4 | `UNEXPECTED_FRAME` |
| `server-only-frame` | 4 r4 | `UNEXPECTED_FRAME` |
| `second-hello` | 4 r4, 6.3 | `UNEXPECTED_FRAME` |
| `data-outside-transfer` (`DATA`/`END` in `READY`) | 4 r4, 6.3 | `UNEXPECTED_FRAME` |
| `request-during-upload` | 6.2 r1, 6.3 | `UNEXPECTED_FRAME` |
| `payload-layout` (too short, too long, trailing bytes) | 4 r3 | `MALFORMED_FRAME` |
| `u64-too-large` | 2 | `MALFORMED_FRAME` |
| `name-bad-utf8`, `name-too-long`, `name-empty` | 5.1 r1–3 | `MALFORMED_FRAME` |
| `undefined-flag` | 5.2 | `MALFORMED_FRAME` |
| `data-empty` | 4 r8 | `MALFORMED_FRAME` |
| `data-beyond-size`, `end-before-size` | 6.3, 7.6 r5 | `MALFORMED_FRAME` |
| `request-before-response` (bytes already received when a response is completed) | 6.2 r1 | served in order |
| `data-before-upload-ok` | 7.6 r3 | served in order |
| `upload-digest-wrong` (upload from offset 0 whose `END` is not its digest) | 7.6 r5 | `HASH_MISMATCH` |
| `alpn-not-portus` | 3 item 4 | closed after the handshake |
| `tls-session-resumed` | 3 item 3 | closed (cannot happen: no tickets are issued) |
| `resumed-after-digest-mismatch` (only with `--misbehave wrong-digest`) | 7.5 r5 | served |
| `continued-after-protocol-failure` (only with `short-download`, `extra-data`) | 7.5 r5, 6.3 | silent close |

`NOTE` — a SHOULD not followed, or something unusual the document does not forbid.

| kind | meaning |
|---|---|
| `name-not-nfc` | a name was sent not in NFC (5.1 r10, the only client SHOULD a server can see) |
| `bytes-before-hello-ok` | a request was sent together with `HELLO` |
| `no-common-version` | `HELLO` range excludes 2 |
| `over-connection-limit` | refused with `TOO_MANY_CONNECTIONS` |
| `resumed-upload-digest-mismatch` | `HASH_MISMATCH` on a resumed upload (7.6 r10 expects it) |
| `timeout-hello`, `timeout-frame`, `timeout-transfer`, `timeout-rate` | a section 9 limit expired on the client's side (idle timeouts and slow downloads are logged only) |
| `eof-inside-frame` | the connection ended inside a frame, outside an upload |
| `unclean-close` | TLS connection ended without `close_notify` |

Not judged, because a server cannot see it: everything the client does with what it receives
(digest check, discarding, name neutralizing, key pinning, its own timeouts), and requests sent
too early that were still in flight when the response was written.

## Misbehaviour switches

For testing a client against a bad server. Off by default; each is a block marked `MISBEHAVE` in
`server.py`.

| `--misbehave` | effect |
|---|---|
| `wrong-digest` | first byte of the SHA-256 in every download's `END` is inverted |
| `short-download` | `END` after half of the announced bytes (downloads with nothing to send are unaffected) |
| `extra-data` | one extra 16-byte `DATA` after the announced bytes, then `END` with the true digest |
| `hostile-names` | every listing also contains `ESC[2J ESC[31m esc.txt`, `line<LF>break.txt`, `U+202E gpj.exe`, `../x` (size 0, in sort order) |
| `refuse-hello` | a valid `HELLO` is answered with fatal `TOO_MANY_CONNECTIONS` |
| `close-before-hello` | the connection is accepted and closed without reading |
| `drop-download` | (extra) the connection is closed after half of the bytes, with no `END` |

## Self-test

```
python3 test_server.py        # -v also prints the VIOLATION/NOTE lines
```

Starts `server.py` on a temporary directory and drives it with its own small client. It
reproduces every frame and every row of section 11 byte for byte, reading the frames from
`docs/protocol.md` itself (and failing if any goes unused), and after each step compares
the recorded `VIOLATION` and `NOTE` kinds with the expected ones (none for conforming traffic).
The TLS part needs the `openssl` command to make Ed25519 certificates and is skipped without it.

## Not implemented, not tested

- TLS limits listed above.
- Per-user share grants: every user gets every share, as asked.
- Kept partial uploads are in memory; a restart deletes its own stale staging files
  (`.portus-ref-upload-*`) in read-write shares.
- `RENAME` and `UPLOAD` without `OVERWRITE` need hard links; elsewhere they answer
  `STORAGE_ERROR`.
- Between the check that a target is not a directory or link and the rename there is a short
  window; inside one server it is closed by a lock, against other programs it is not.
- Windows: rule 8 has a simple check, never run.
- Not run: Python 3.9 and 3.10 (the code parses as 3.9; run on Linux and macOS);
  the download rate cut-off; behaviour on case- or
  normalization-insensitive filesystems; two servers on one directory.

## How independent it is

Everything but folders was written from the document alone. Paths, `MKDIR`, folder listings,
moves, `RECURSIVE` deletes and `used` over the whole tree were added by an author who had also
read the Java server, so for those parts it is not an independent implementation: an error of
reading shared by both would pass. Where its author found the document unclear, the document
was made precise. One known gap: moving a folder
(`os.rename`) would replace an empty folder that some other process creates at `to` between
the check and the move; this server's own changes are serialized by its lock, and Python's
standard library has no `RENAME_NOREPLACE`.
