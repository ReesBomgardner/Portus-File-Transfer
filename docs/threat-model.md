# Threat model

What Portus defends against, how, and the test that shows it. Where it has no defense, that is
said too. Decisions referred to as ADR-n are in [adr/](adr/README.md).

## System

```
  portus (CLI) ─┐                               ┌─ shares: folders on the server's disk
                ├── TLS 1.3, both sides' keys ──▶ server ─┼─ authorized_keys, portus.conf
  Portus app ───┘   checked in the handshake    │  (portus-server, ├─ audit log, anchors
     │                                          │   or the app)    └─ server key (PKCS12)
     └─ may run its own server, on loopback, with keys that exist only in memory
```

Trust boundaries:

| # | Boundary | How it is enforced |
|---|---|---|
| B1 | The network between a device and the server | TLS 1.3 with both keys pinned or authorized (ADR-0001, ADR-0002) |
| B2 | A share and the rest of the server's disk | Path rules and a walk that never follows a link (ADR-0003) |
| B3 | Other accounts and programs on the same machine | Keys checked on loopback as on the network; key files must be private |
| B4 | A device and what a server sends it | Sizes, digests and names checked by the client before anything is kept |
| B5 | The build and third-party code (FlatLaf) | Checksum pinned in the Makefile |

Assets: file contents and names in the shares; files elsewhere on the server; files in the
folder a device writes to; the server's and devices' private keys; the server's availability;
the audit log.

Attackers:

- **A1 on-path network attacker:** reads and changes traffic (shared Wi-Fi, ARP spoofing).
- **A2 reachable peer:** any host that can open a TCP connection to the port.
- **A3 local user:** another account, or another program, on the server or a device.
- **A4 hostile server:** a server a device connects to, or something posing as one.
- **A5 supply chain:** whoever can change what the build downloads.

Out of scope: an attacker with the server's own OS account or root, physical access, and side
channels.

Who is protected against what:

| Attacker | Protected |
|---|---|
| A1, A2, A4: the network, a reachable peer, a hostile server | Yes: this is what the design is for |
| A3 without write access to a share | Yes: keys are checked on loopback too, and key files must be private |
| A3 who can write into a share | Partly. A hard link to a file elsewhere isn't served unless the share allows hard links, and is never written through (T10; not on Windows, where Java can't see a link count); staging is private. A folder swapped for a link during an operation is accepted (T5) |
| The server's own account, root, an administrator | No. They can change the files, the keys and the audit log; only anchors copied off the machine show the log was rewritten (R2) |

## Spoofing

| ID | Threat | Mitigation | Evidence |
|---|---|---|---|
| S1 | A peer poses as a device | The device's key is checked in the TLS handshake against `authorized_keys`, before any protocol byte is read | `TlsTest.anUnauthorizedKeyIsRefusedAndToldWhy` |
| S2 | Something poses as the server | The server's key is pinned on first contact and any other is refused before a request is sent. First contact relies on a person comparing fingerprints, or on a pairing code (`portus://HOST:PORT#SHA256:…`) passed over a channel the person trusts, which pins the key before the first connection | `TlsTest.aChangedServerKeyIsRejectedBeforeAnythingIsSent`, `TlsTest.asksOnFirstContactAndRemembersTheAnswer`, `CliTest.aPairingCodeTrustsItsKeyAndNoOther` |
| S3 | A local program takes the app's own server's port | The bundled server uses a port of its own and keys made in memory at each start; the app accepts that server key and no other | `WorkbenchEngineTest.nothingElseMayAnswerInTheBundledServersPlace` |
| S4 | Loopback treated as trusted | Loopback gets no exemption from keys or bans; the tests run over it | `TlsTest` |

## Tampering

| ID | Threat | Mitigation | Evidence |
|---|---|---|---|
| T1 | Traffic changed or replayed in transit | TLS 1.3; every connection is a full handshake | `TlsTest.aByteChangedOnTheWireIsRejected`, `TlsTest.aReplayedConnectionIsRejected`, `TlsTest.everyConnectionIsAFullHandshake` |
| T2 | A download truncated or corrupted, by the network or the server | Announced size, `END` and SHA-256; a partial file never takes the final name | `ProtocolTest.clientDoesNotAcceptATruncatedOrCorruptedDownload` |
| T3 | A device changes files it shouldn't | Per-share grants, read-only or read-write; replacing needs `OVERWRITE`; a recursive delete needs its flag, and the app asks first and counts what goes | `AuthorizationTest.eachUserSeesOnlyTheSharesGrantedToThem`, `ProtocolTest.foldersAreMadeListedMovedAndDeleted` |
| T4 | Writing outside a share through a path, a link or a junction | Paths checked segment by segment and walked one folder at a time without following links; any reparse point is a link; links inside a deleted folder are removed, never followed | `ProtocolTest.noRequestFollowsALinkAtAnyLevel`, `ProtocolTest.noRequestEntersAJunctionAndADeleteLeavesItsTargetAlone` (Windows), `ProtocolTest.aStagingFolderReplacedByALinkIsNotUsed`, `WindowsRulesTest.aJunctionOrAnyOtherReparsePointIsNotAFolder` |
| T5 | A folder swapped for a link between the server's check and its use | **Accepted** (see Accepted risks) | By inspection |
| T6 | An interrupted transfer corrupts or replaces a good file | Uploads are staged and moved into place only after the digest matches; downloads likewise | `ProtocolTest` |
| T7 | Malformed frames | Strict parser, reachable only after a key is authorized; fuzzed with Jazzer; compared with a decoder written from the specification alone | `ProtocolTest`, `make check-decoders`, [testing.md](testing.md) |
| T8 | A name carries terminal escapes or display-steering characters | Control characters, line separators, bidi overrides and zero-width characters refused in names; everything printed or logged is escaped | `ProtocolTest.refusesInvalidNamesWithoutClosing`, `CliTest.whatAServerSendsNeverReachesTheTerminalRaw` |
| T9 | A substituted FlatLaf jar runs inside the app | SHA-256 pinned; checked on download and on every build | Makefile (`FLATLAF_SHA256`) |
| T10 | A hard link in a share to a file elsewhere (A3): read through it, or a partial upload linked to a file the server can write, then appended to by a resume | A file with another name is not listed, read, renamed or deleted unless its share has `hard-links NAME allow`; a partial upload with another name is started over, never written into; staging is private (mode 700). Not on Windows: Java can't read a link count there | `ProtocolTest.aFileWithAnotherNameIsServedOnlyWhereTheShareAllowsIt`, `ProtocolTest.aPartialUploadWithAnotherNameIsNeverWrittenInto` |
| T11 | Another program writes into a file while it is downloaded, so the bytes mix two versions under one digest | The server checks the open file's size, and its time while the name still leads to it, before `END`; if either changed it ends with `STORAGE_ERROR` | `ProtocolTest.aDownloadOfAFileWrittenIntoMeanwhileEndsWithAnError` |
| T12 | A name Windows treats specially (`a:b`, `NUL`, a trailing dot) | Refused where Windows' rules apply (ADR-0006) | `ProtocolTest.aServerUnderWindowsRulesRefusesNamesWindowsCanNotHold`, `WindowsRulesTest` |

## Repudiation

| ID | Threat | Mitigation | Evidence |
|---|---|---|---|
| R1 | An action can't be tied to a device | Every connection and operation is recorded with the device's name and key | `AuthorizationTest.theAuditLogRecordsWhoDidWhatAndDetectsChanges` |
| R2 | The record is changed or cut short | Append-only, hash-chained audit log with a verifier; changes are refused while it can't be written; anchors, copied off the machine, show entries cut from the end | `AuthorizationTest.nothingIsChangedWhileTheAuditLogCannotBeWritten`, `AuthorizationTest.anchorsShowEntriesRemovedFromTheEndOrALogRewritten` |
| R3 | A name forges a log line | Every name is escaped; every message is one line | `ProtocolTest.logsTheReasonForEveryError` |

## Information disclosure

| ID | Threat | Mitigation | Evidence |
|---|---|---|---|
| I1 | Names and contents read in transit | TLS 1.3; only TLS records cross the wire | `TlsTest.onlyTlsRecordsCrossTheWire`, `docs/tls-capture.pcap` |
| I2 | A device reads what it wasn't given, or probes for share names | Nothing is reachable without a grant; a missing share and a forbidden one answer with the same bytes (timing not measured) | `AuthorizationTest.aMissingShareAndAForbiddenShareAnswerWithTheSameBytes` |
| I3 | Hidden files, uploads in progress, files outside a share | Names beginning with `.` are reserved; partial uploads are staged where no request reaches; a file under a hidden spelling is not reached through a valid one | `ProtocolTest.aFileStoredUnderAHiddenSpellingIsNotReachedThroughAValidOne` (APFS) |
| I4 | Server paths or internals leaked to devices | Errors are codes; paths appear only in the server's own log | `ProtocolTest` |
| I5 | Sizes and timing seen by a passive observer | **Accepted:** encryption hides contents and names, not sizes | — |
| I6 | A name drawn as markup in the app (an `<img>` fetching a URL) | Every view draws names and frame contents as plain text | `WorkbenchTextTest`, `SharingTest.aDeviceNameCanNotBeMarkup` |

## Denial of service

| ID | Threat | Mitigation | Evidence |
|---|---|---|---|
| D1 | Slow or stalled clients hold connections | Handshake and request deadlines, an idle timeout during transfers | `ProtocolTest.oneClientHangingUpOrStallingDoesNotHoldUpOthers` |
| D2 | A connection flood | Unidentified connections limited per source and in total; handshake deadline | `TlsTest.limitsConnectionsThatHaveNotIdentifiedThemselves` |
| D3 | The disk filled by uploads | Capacity reserved per share at approval, atomically; the disk keeps `limit keep-free` free after every upload in progress | `AuthorizationTest.parallelUploadsNeverExceedTheCapacity`, `ProtocolTest.uploadsAreBoundedByTheDiskNotByAFileSize` |
| D4 | One bad connection takes down the server | Each connection on its own virtual thread; every failure confined to it | `ProtocolTest`, `ServerStateFuzzer` |
| D5 | A hostile server streams an endless download | The client stops at the announced size | `ProtocolTest.clientRefusesMoreDataThanAnnounced` |
| D6 | Failed handshakes burn CPU | Bans with backoff, refused before any TLS work | `TlsTest.bansAnAddressAfterRepeatedFailedHandshakes` |
| D7 | Very deep or wide trees | Depth is bounded (32 levels); usage and recursive deletes walk the whole tree, so a share of millions of entries is slow | Not measured |

## Elevation of privilege

| ID | Threat | Mitigation | Evidence |
|---|---|---|---|
| E1 | A device gets more than its grant | One enforcement point decides every request; it agrees with an independent model on random requests | `AuthorizationTest.theServerAgreesWithAModelOnRandomRequests` |
| E2 | Escaping a share to the server account's other files | As T4 | As T4 |
| E3 | An escape is worth the whole account running the server | In the container image: not root, read-only root file system, no capabilities, `no-new-privileges`, no shell (ADR-0005) | `DockerTest` |
| E4 | The app exposes local files to the network | Its own server listens on loopback only; sharing to the network is a separate, explicit setting, with the same keys, grants and bans as `portus-server` | `SharingTest.theAppSeesEveryFolderAndADeviceOnlyWhatItIsGranted` |

## Keys

| Threat | Mitigation | Evidence |
|---|---|---|
| A key file copied from disk | Keystores and passphrase files must be private (mode 600, or an owner-only access list on Windows) or the server refuses to start; 600,000 PBKDF2 iterations | `TlsTest.keysAreStoredPrivateAndSlowToGuess`, `WindowsRulesTest.aPrivateFilesAccessListMayNameOnlyItsOwnerSystemAndAdministrators` |
| A device lost or retired | Removing its line, or removing it in the app, cuts it off within a second, transfers included | `TlsTest.aRevokedKeyIsCutOffAndRefused`, `SharingTest.aRemovedDeviceIsCutOffWithinASecond` |
| The server key possibly copied, or its passphrase forgotten | Replaced in the app or with `portus-keygen`; each device then refuses the server until it accepts the new key deliberately: removing the server from the app's server list (×), `portus --forget HOST PORT`, or a new pairing code after either | `SharingTest.aReplacedServerKeyIsRefusedUntilTheDeviceForgetsTheOldOne` |
| Someone at the unlocked desktop adds a device | Accepted: they could edit `authorized_keys` as well. Nothing is added from the network | `SharingTest.theFilesTheAppWritesPassTheServersOwnCheck` |

## Accepted risks

**A folder swapped for a link during an operation (T5).** The server checks each folder of a
path without following links, then hands the whole path to the system, which would follow a link
in any folder of it. A program on the server that replaces a checked folder with a link in that
gap sends the operation wherever the link points. The last segment is safe: downloads and partial
uploads are opened without following links, and delete, rename and the final move act on a link
itself. No client request can make a link, so this needs someone who can already change the
share's folders on the server, and who wins a race. The fix opens each folder relative to the one
before (`openat` with `O_NOFOLLOW`), which Java lacks without native code. Don't give other
accounts or untrusted programs on the server write access to a share's folder.

**Entries cut from the end of the audit log (R2).** A hash chain in one file shows any entry
changed, removed, reordered or inserted, but not entries removed from its end, or every hash
rewritten from a changed entry onward, by someone who can write the file. Both are caught only
against anchors kept where the server can't write: with `audit-anchor` set, the server appends
the chain's head there every day, every 100 entries and every minute it has moved, and
`portus-audit verify` compares them. Copy the anchor file off the machine, by pulling it from
another one, so that nothing on the server can change the copies. For example, write it into a
share of its own and grant that share read-only to one device:

```
share        audit  /var/lib/portus/audit
grant        backup-pc  audit  ro
audit-anchor /var/lib/portus/audit/anchors.txt
```

and have that device fetch it on a schedule into a new file each time:
`portus --key=backup-pc.p12 HOST 3443 get audit anchors.txt anchors-$(date +%F).txt`. Any of those
copies, given to `portus-audit verify audit.log --anchors=…`, shows a log rewritten since.

**On Windows, a file open in another program can't be replaced.** The upload is refused,
nothing is lost, and the message says to try again once the file is closed.

**Sizes and timing (I5)** are visible to a passive observer.

## Keeping this honest

Every mitigation cites a test; one without a test is listed as partial or "by inspection". A
change that closes a threat adds the test that would have failed before it.
