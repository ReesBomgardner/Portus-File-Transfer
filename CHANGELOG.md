# Changelog

## 1.0.1 (2026-12-03)

- Settings shows both "Reachable by" choices; "Only this computer" was hidden at the window's
  usual size.
- On Linux, the hint under This Device's Key is no longer cut off in the smallest window.

## 1.0.0 (2026-12-02)

The first public release.

- **The app** for macOS, Windows and Linux: a local folder beside a server's shared folders, uploads
  and downloads of files and whole folders, drag and drop, a transfer queue, light and dark
  themes with an accent color, and a Protocol Inspector.
- **Sharing from the app:** a computer serves chosen folders to the devices added to it, each
  with No access, Read only or Read and write per folder; on the home network or this computer
  only. A removed device is cut off within a second.
- **Keys, not passwords:** an Ed25519 key per device, made in the app; the server's key pinned
  on first connection, or before it from a pairing code (`portus://HOST:PORT#SHA256:…`) that
  the server prints and the app shows; a server key that can be replaced, after which each
  device accepts the new one deliberately (`portus --forget`, or × in the app's server list).
- **The Portus protocol** inside TLS 1.3 ([`docs/protocol.md`](docs/protocol.md)): 64-bit sizes,
  SHA-256 per file, resumable transfers, paged listings, folders.
- **The server without a window** (`portus-server`), configured by `portus.conf` and
  `authorized_keys`, with quotas, per-device grants and a hash-chained audit log; a Docker
  image; a command-line client. Hard-linked files are served only from shares that allow them,
  and a download whose file another program writes into ends with an error. On Windows, a
  key or passphrase file made from an Administrator window is accepted as private.
