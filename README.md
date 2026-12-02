# Portus

[![Tests](https://github.com/ReesBomgardner/Portus-File-Transfer/actions/workflows/test.yml/badge.svg)](https://github.com/ReesBomgardner/Portus-File-Transfer/actions/workflows/test.yml)

Secure file transfer between your own computers. One computer shares its folders; your other
devices connect to it with keys instead of passwords, over TLS 1.3. For macOS, Windows and
Linux, written in Java 21.

![Portus: a local folder on the left, a server's shared folder on the right](docs/images/files.png)

- **Its own protocol, specified first.** [`docs/protocol.md`](docs/protocol.md) defines
  every frame with MUST and SHOULD rules. A second server and a second decoder were written
  from the specification alone, to show it is enough to build from, and the Java client is
  tested against them.
- **Keys, not passwords.** Each device has its own Ed25519 key. A device pins the server's key
  the first time it connects and refuses any other afterwards. A device removed on the server
  is cut off within a second. [`docs/threat-model.md`](docs/threat-model.md) says what this
  defends against, and what it doesn't.
- **Checked from outside.** TLS checked with OpenSSL and Wireshark, the parser, server and
  client fuzzed with Jazzer, the tests run on macOS, Windows and Linux
  ([`docs/testing.md`](docs/testing.md)).

## What it does

- Share a computer from the app: which folders, which devices, and whether each may read or
  also write. Reachable from the home network, or this computer only.
- Move files and whole folders in either direction, by button or by dragging. Transfers queue,
  resume where they stopped, and are checked end to end with SHA-256. Nothing is replaced
  without asking.
- A Protocol Inspector, for the curious: each frame as it was sent, inside the encryption.
- Light and dark themes, and an accent color.
- A command-line client and a server without a window (`portus-server`), with a Docker image.

## Get it

Download the `.dmg` (Mac), the Windows zip or the Linux `.tar.gz` from [Releases](https://github.com/ReesBomgardner/Portus-File-Transfer/releases).
None needs Java. They aren't signed, so the first start needs Open Anyway (Mac: System
Settings ▸ Privacy & Security) or Run anyway (Windows: More info). Then follow
[`docs/setup.md`](docs/setup.md): share a computer, add a device, connect.

## Build it

JDK 21 or newer (`JAVA_HOME`; on a Mac a JDK 21 is found by itself).

```sh
make run-workbench   # the app, with its own server on this machine
make test            # the tests
make package         # the app and the command-line tools, each with its own Java, in build/package/
```

On Windows, `make` is replaced by the PowerShell scripts in [`tools/windows/`](tools/windows/README.md).
The app's look comes from [FlatLaf](https://www.formdev.com/flatlaf/), which `make` downloads
and checks against a pinned SHA-256; the server and the command line have no dependencies.

## Documentation

| | |
|---|---|
| [Setting up](docs/setup.md) | Sharing, adding devices, replacing keys, a server without a screen |
| [Threat model](docs/threat-model.md) | What Portus defends against, threat by threat |
| [Protocol](docs/protocol.md) | The specification, and [each rule's test](docs/conformance.md) |
| [Testing](docs/testing.md) | What is tested, and with what |
| [Decisions](docs/adr/README.md) | Why TLS 1.3, why keys only, and the other choices |
| [RSA](docs/writeup-rsa.md) | Why textbook RSA fails, why OAEP exists, why TLS 1.3 dropped RSA key exchange |
| [Security](SECURITY.md) | Reporting a vulnerability |

Found a problem or have a suggestion? Help ▸ Report a Problem in the app, or
[open an issue](https://github.com/ReesBomgardner/Portus-File-Transfer/issues/new/choose).

## Layout

```
protocol/    frames, messages, names, TLS and keys, the client
server/      the server, its policy and audit log
cli/         the command-line client
workbench/   the app: its engine, the sharing server, the window
test/        the tests (make test)
tools/       the second server and decoder, a Wireshark dissector, fuzzing, packaging
```

Each module compiles with only the modules it may use: `protocol` sees nothing, the server and
the command line see `protocol`, and only the app may use Swing. `make check-boundaries` (part
of `make test`) proves each forbidden dependency fails to compile.

## License

[MIT](LICENSE). FlatLaf is Apache-2.0 ([`THIRD-PARTY-NOTICES.txt`](THIRD-PARTY-NOTICES.txt)).
