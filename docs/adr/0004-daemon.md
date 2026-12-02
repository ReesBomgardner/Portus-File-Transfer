# ADR-0004: The server as a daemon: one configuration file, a recorded stop, two checks

- Status: Accepted
- Threats: R1, R2, D1, S1 in [threat-model.md](../threat-model.md)
- Related: ADR-0002 (decision 10, the passphrase file), ADR-0003 (decision 9, configuration)

## Context

A server run by Docker or a service manager starts unattended, is stopped by SIGTERM, has its
health checked by a command, and is configured by people editing a file while it runs. A stop
must not cut transfers silently or leave a gap in the audit log.

## Decision

1. **One file describes the server.** `portus.conf` holds the server's own settings (`listen`,
   `key`, `passphrase-file`, `authorized-keys`, `audit-log`, `audit-anchor`, `anchor-every`,
   `anchor-seconds`, `health-key`, `limit`) beside its shares and grants. One line format, so no
   parser library; relative paths are relative to the file. Keys stay in `authorized_keys`.
2. **The program takes `--config=FILE` and nothing else that configures it.** Any other option
   is refused, so there is one place to look for what a server does.
3. **What a change reaches.** Shares, grants and authorized keys apply to the next request. The
   server's own settings apply at the next start; an edit to them while it runs is reported once
   in the server log and as `CONFIG_WARNING` in the audit log, and an error leaves the running
   settings in force.
4. **Addresses are IP literals.** `listen localhost:3443` is refused: a server must not wait on
   DNS to start, and "localhost" can resolve to an address nobody meant.
5. **The operator makes the server key** (`portus-keygen`) before the first start, and the
   server refuses to start without one, so its fingerprint is known before any device pins it.
6. **A stop on purpose.** On SIGTERM or Ctrl-C the server stops accepting, closes connections
   waiting for their next request, gives requests in progress up to `limit stop-grace` seconds
   (default 5, inside Docker's 10), records `SERVER_STOP` with how many were cut, anchors the
   log's last entry, and exits. `SERVER_START` is recorded too. The exit status after a signal
   is the JVM's (143 for SIGTERM): catching the signal itself needs `sun.misc.Signal`, outside
   `java.base`, which is all the server may use. A cut transfer resumes when the client tries
   again, so the protocol has no "server stopping" error.
7. **`--check-config`** reads the file and everything it names (key and passphrase, authorized
   keys, health key, share folders, the file-name encoding, the audit log's chain and anchors)
   and serves nothing, so a change can be checked before a restart. Whether the port is free is
   not checked.
8. **`--health`** connects with the key named by `health-key`, requires the server to present
   the key in the configuration, and completes the handshake and a `PING`. A health key is
   authorized like any other and should be granted nothing. Each check is one line in the audit
   log. A TCP or TLS-only probe was rejected: any server on the port, or a stuck one, passes it.
9. **A failed audit write fails closed for changes.** If an entry can't be written, uploads,
   new folders, deletes and renames are refused until it can, with a loud alert; reads go on.

## Consequences

- A script written for any other way of starting the server fails loudly instead of serving
  something unintended.
- Restarting is lossless for transfers; the audit log shows every start and stop.
- There is no systemd unit; Docker, Task Scheduler on Windows (ADR-0006) and the app cover the
  ways the server is run.

## Verification

`DaemonTest` (in `make test`) covers: the parser's refusals, line by line; an in-process stop
with an idle connection (closed at once) and an upload in progress (given the grace, then
counted); the real program stopped by SIGTERM with a client connected (exit 143, the audit log
verifies and ends with `SERVER_STOP`, anchored to its last entry); an edited setting reported as
needing a restart; `--check-config` passing a good file and naming each problem in a bad one;
`--health` failing with nothing listening, passing for this server, and failing for another
server on the port and without a health key.
