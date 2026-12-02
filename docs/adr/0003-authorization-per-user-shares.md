# ADR-0003: Authorization is per device, by share, deny by default

- Status: Accepted
- Threats: T3, T4, T5, I2, I3, D3, E1, E2 in [threat-model.md](../threat-model.md)
- Depends on: ADR-0002 (a verified device name per connection)

## Context

Several devices, and the people who own them, use one server. Each should reach only the folders
it was given, read-only where that is all it needs, without filling the disk or reaching anything
outside those folders.

## Decision

1. **Model.** A *share* is a name, a folder on the server and an optional capacity. A device is
   *granted* shares, each read-only (`ro`) or read-write (`rw`). `grant * NAME ro|rw` grants a
   share to every authorized device. Nothing else grants access. Shares may not overlap on disk.
2. **Deny by default.** Read-only allows listing and downloading; read-write adds uploading,
   making folders, renaming, moving and deleting. A move across shares is refused.
3. **One enforcement point.** Every request is decided by the `Policy`, asked again for each
   request, before any filesystem call; handlers reach files only through paths it resolved.
   The Makefile's module-boundary check keeps this code out of the clients.
4. **Paths are walked, not trusted.** A path is checked segment by segment (no `.`, `..`, empty
   segment, `\`, leading `.`, at most 32 segments and 4,096 bytes) and walked one folder at a
   time from the share's root, each read without following links. A symbolic link, a Windows
   junction or any other reparse point is not listed, entered, written through or counted.
5. **Names.** Normalized to NFC on input and listed in NFC. Refused: control characters, line
   and paragraph separators, bidirectional override and isolate characters, and U+200B, U+2060
   and U+FEFF. A file already on disk under a name the protocol can't carry is hidden and logged.
   Where Windows' rules apply, the names Windows can't hold are refused too (ADR-0006).
6. **Capacity is reserved before any data is sent.** At upload approval the declared size is
   checked and reserved in one atomic step per share, counting stored files and uploads in
   progress, so two uploads that each fit alone can't both be approved when together they don't.
   The disk as a whole keeps `limit keep-free` (default 1 GiB) free after every upload in
   progress. There is no per-file size limit.
7. **Replacing needs an explicit flag.** Without `OVERWRITE`, an upload or rename onto an
   existing name is refused.
8. **Refusals don't leak.** A share a device may not use is answered with exactly the bytes of
   one that doesn't exist.
9. **Configuration.** Shares, capacities and grants are lines in `portus.conf`; keys are in
   `authorized_keys` (ADR-0002), joined by device name. Both are re-read when they change; a
   version that doesn't parse leaves the previous one in force and is reported in the server log
   and the audit log.
10. **A share on a filesystem that rewrites names is refused** at start and by `--check-config`:
    HFS+ stores names in a decomposed form, so every name with an accent would be stored and then
    hidden.

## Options considered

| Option | Why not |
|---|---|
| **Shares with grants and capacities in one file** | Chosen |
| Map devices to OS accounts and rely on file permissions | Needs root, differs by OS, fights the container image, and hides the rules from this project's tests. |
| Per-file access lists | Hard to audit and explain; the use is folders shared among a household. |
| Capability URLs or signed tokens per path | Bearer secrets that leak through logs and screenshots. |
| A process per user, chroot | Not available from Java without native code and root. The container image is the process-level layer (ADR-0005). |

## Consequences

- Every request names its share; the protocol lists shares as well as files (`LIST_SHARES`).
- Usage is counted from the folder on every upload and every share listing, so it can't drift
  from what is on disk. That is slow for shares of very many files.
- Two devices with write access to one share can replace each other's files, with `OVERWRITE`.
- A partial upload kept for resume holds its reservation until it completes or expires.
- One race remains: a program on the server that swaps a checked folder for a link between the
  check and the use. It needs write access to the share on the server itself
  ([threat-model.md](../threat-model.md), T5).

## Verification

- Each device sees only the shares granted to it; a missing share and a forbidden one answer
  with the same bytes (`AuthorizationTest`).
- The server agrees with an independent model of the rules on random requests
  (`AuthorizationTest.theServerAgreesWithAModelOnRandomRequests`).
- Concurrent uploads never exceed a share's capacity
  (`AuthorizationTest.parallelUploadsNeverExceedTheCapacity`).
- No request follows a link or enters a junction at any level
  (`ProtocolTest.noRequestFollowsALinkAtAnyLevel`, `ProtocolTest.noRequestEntersAJunctionAndADeleteLeavesItsTargetAlone`).
