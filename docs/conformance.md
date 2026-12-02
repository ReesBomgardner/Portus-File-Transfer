# Conformance: each rule of the protocol and the test that checks it

Maps the requirements of [protocol.md](protocol.md) to the tests that would fail if they were
broken. Tests are methods of `test/portus/ProtocolTest.java` unless another class is named.
Every test that talks to the server does so inside TLS 1.3 with client keys. Rules checked
outside the test suite (Jazzer, Wireshark, OpenSSL) are in [testing.md](testing.md).

| Section | Requirement | Test |
|---|---|---|
| 3 (2) | TLS 1.3 only; older versions refused | `TlsTest.refusesOlderTlsVersions`, `TlsTest.opensslSeesTls13OnlyAndNoResumption` |
| 3 (2) | The client's key is checked in the handshake; no protocol byte is read from an unauthorized or keyless peer | `TlsTest.anUnauthorizedKeyIsRefusedAndToldWhy` |
| 3 (2), ADR-0002 | A key removed from the list is refused, and its open connections are closed (the test allows 2 s for the 1 s of section 7) | `TlsTest.aRevokedKeyIsCutOffAndRefused` |
| 3 (3) | No resumption: every connection is a full handshake | `TlsTest.everyConnectionIsAFullHandshake`, `TlsTest.opensslSeesTls13OnlyAndNoResumption` |
| 3 (4) | ALPN `portus` is required | `TlsTest.refusesAPeerThatDoesNotAskForThePortusProtocol`, `TlsTest.negotiatesTls13WithBothKeysAndThePortusProtocol` |
| 3 (6) | A refused key is reported to the user as such, with its fingerprint | `TlsTest.anUnauthorizedKeyIsRefusedAndToldWhy`, `TlsTest.aRevokedKeyIsCutOffAndRefused`; the one reconnect after a slow first-contact answer by inspection (`TlsClient.connect`) |
| 3 (6), ADR-0002 | The command-line client asks on first contact, never accepts an unseen key unattended, stops on a changed key, and reports a refused key as that | `CliTest.theFirstConnectionAsksAndRemembersOnlyAYes`, `aScriptNeverAcceptsAKeyNobodyLookedAt`, `aChangedServerKeyStopsEverything`, `aKeyTheServerDoesNotKnowIsToldSo` |
| 3 (8), ADR-0002 (5) | A line of the authorized-keys file that is not `SHA256:` + 43 base64 characters + user is an alert and an audit entry, at start and on change, and authorizes nobody | `AuthorizationTest.aMalformedAuthorizedKeysLineIsRefusedLoudly` |
| 4 | Frames encode and decode exactly as the document's examples | `specExamplesMatchByteForByte` (reads section 11 from the document) |
| 4 | Any split of the byte stream gives the same result | `handlesARequestDeliveredOneByteAtATime` |
| 4, 10 | The parser gives a verdict on every input and throws nothing | `parserGivesAVerdictOnEveryInput`; Jazzer ([testing.md](testing.md)) |
| 4 (2) | A length above 65,536 is refused before the payload is read | `refusesFramesThatBreakTheFraming` |
| 4 (3) | Short, long or rule-breaking payloads are malformed | `refusesMalformedPayloads`; `make check-decoders` |
| 4 (4) | Unknown types, server-only types, and frames out of state are refused | `refusesFramesThatBreakTheFraming`, `refusesAnUploadThatBreaksItsOwnDeclaration` |
| 4 (5) | Length is checked before type | `refusesFramesThatBreakTheFraming` |
| 4 (8) | Every frame type is 0x10 or above | By inspection of `FrameType`; a first byte below it is closed in silence (`answersNothingToAPeerThatIsNotPortus`) |
| 5, 7.5 | The client fails only with an I/O error on any server bytes, and keeps a download only if it is what the server sent and digested | `ClientReplyFuzzer` (briefly in `make test`; Jazzer: [testing.md](testing.md)) |
| 5.1, T8 | Nothing a server sends reaches the terminal unescaped, and no server-chosen name becomes a local path | `CliTest.whatAServerSendsNeverReachesTheTerminalRaw`, `ReferenceServerTest.aMisbehavingServerIsNotBelieved` |
| 5.1 (1–3) | Names are strict UTF-8, at most 1,024 bytes, not empty | `refusesMalformedPayloads` |
| 5.1 (4–7) | Invalid names are refused without closing | `refusesInvalidNamesWithoutClosing` |
| 5.1 (5) | Bidirectional override and isolate characters are refused | `refusesInvalidNamesWithoutClosing` |
| 5.1 (8) | A server whose files are on Windows refuses names Windows treats specially (`<>:"|?*`, device names, a trailing dot or space); a client on Windows never downloads to one (ADR-0006). Checked here with the rule forced on, and on Windows by `tools\windows\test.ps1` | `ProtocolTest.aServerUnderWindowsRulesRefusesNamesWindowsCanNotHold`, `WindowsRulesTest`, `WorkbenchEngineTest.onWindowsANameWindowsCanNotHoldIsNeverDownloaded` |
| 5.1 (9, 10) | Names are normalized to NFC before use | `normalizesNamesToNfc` |
| 5.1 (11) | A file stored under a hidden spelling is not reached through a valid one (skips except on a filesystem that equates spellings, such as APFS) | `ProtocolTest.aFileStoredUnderAHiddenSpellingIsNotReachedThroughAValidOne`, `aNameDifferingOnlyInCaseIsLeftToTheFilesystem` |
| 5.1 (11) | Invalid or non-NFC names on disk are hidden, and each is logged once | `logsEveryNameItHides` |
| 5.2 (1–3) | A path field is strict UTF-8, at most 4,096 bytes, empty only in `LIST`'s `folder` | `refusesMalformedPayloads`; `make check-decoders`; reference server `t_refusals` |
| 5.2 (4–7) | An empty segment, a leading or trailing `/`, `.`, `..`, a hidden segment, a bad character in any segment, more than 32 segments: `INVALID_NAME`, not fatal | `refusesInvalidNamesWithoutClosing`, `AuthorizationTest.theServerAgreesWithAModelOnRandomRequests` |
| 5.2 (8, 9) | Paths are normalized to NFC; "inside" is by whole segments | `refusesInvalidNamesWithoutClosing`, `foldersAreMadeListedMovedAndDeleted` |
| 5.2 (10, 11) | A path is walked one segment at a time; a link at any level is never followed or written through; a missing folder is `NOT_FOUND` | `noRequestFollowsALinkAtAnyLevel`, `servesOnlyFilesAndFoldersAndNeverALink`; reference server `t_folders` |
| 5.2 (10) | A Windows junction, or any folder that is also a reparse point, is a link: not listed, entered, written through or counted | `noRequestEntersAJunctionAndADeleteLeavesItsTargetAlone`, `aJunctionDoesNotCountAgainstTheShare` (both Windows only), `WindowsRulesTest.aJunctionOrAnyOtherReparsePointIsNotAFolder`; reference server `t_junctions` (Windows only) |
| 5.2 (10) | A folder under a spelling the protocol hides is not entered through a valid one | `aFolderStoredUnderAHiddenSpellingIsNotEnteredThroughAValidOne` (skips except on APFS) |
| 5.2 (12) | A file with another name (a hard link) is not listed, read, renamed or deleted, and its name is `NAME_UNAVAILABLE` to an upload, unless the share allows hard links; a partial upload with another name is started over, never written into; staging is private where the system has permissions | `aFileWithAnotherNameIsServedOnlyWhereTheShareAllowsIt`, `aPartialUploadWithAnotherNameIsNeverWrittenInto` (both skip on Windows, where Java can't read a link count) |
| 5.3 | Undefined flag bits (`DELETE` accepts 0 and 4), a `kind` other than 1 or 2, and values above 2^63 − 1 are malformed | `refusesMalformedPayloads`; `make check-decoders` |
| 6, 7.4, 7.5 | Upload and download state machine: confirmed uploads are complete and correct, nothing unvouched is stored, downloads match what was announced, quota and share boundaries hold, across broken and resumed sequences | `ServerStateFuzzer` (briefly in `make test`; Jazzer: [testing.md](testing.md)) |
| 6.1 (1, 4–6) | `HELLO` is answered with the server's limits | `handshakeAnnouncesTheServersLimits` |
| 6.1 (2) | Anything that is not a `HELLO` gets no answer | `answersNothingToAPeerThatIsNotPortus` |
| 6.1 (3) | Bytes after `max_version` are ignored | `handshakeAnnouncesTheServersLimits` |
| 6.1 (4) | No common version: `UNSUPPORTED_VERSION` | `refusesAVersionItDoesNotSpeak` |
| 6.1 (4), 9 | Connections beyond the limit: `TOO_MANY_CONNECTIONS` | `refusesConnectionsBeyondTheLimit` |
| 6.2 (1, 4) | Several connections, each with one request at a time; a connection out of step is never reused | `CliTest.browsingWorksDuringATransfer`, `aConnectionLeftOutOfStepIsNotUsedAgain`, `ReferenceServerTest.severalConnectionsEachKeepToOneRequestAtATime` |
| 7 | Access is evaluated at the time of each request | `AuthorizationTest.aChangedGrantAppliesToTheNextRequestOnAnOpenConnection`, `readsItsPolicyFromAFileAndKeepsTheLastGoodOne` |
| 7 (revocation) | A revoked key's idle connection is sent `ACCESS_REVOKED` and closed within a second, without having asked for anything | `TlsTest.anIdleConnectionOfARevokedKeyIsClosedWithinASecond` |
| 7 | All of section 7's rules together, against a model, on 2,000 random requests | `AuthorizationTest.theServerAgreesWithAModelOnRandomRequests` |
| 7 | Only regular files and folders exist; links, junctions included, are not listed or followed | `servesOnlyFilesAndFoldersAndNeverALink`, `listsMoreThan255FilesInPages`, `noRequestEntersAJunctionAndADeleteLeavesItsTargetAlone` (Windows only) |
| 7 | An upload whose folder is deleted meanwhile is answered `NOT_FOUND` at `END` and discarded | `anUploadWhoseFolderGoesAwayIsRefusedAtTheEnd`; reference server `t_folders` |
| 7 | An upload in progress is invisible to other requests; a second is `BUSY` | `anUploadInProgressIsInvisibleToOtherRequests` |
| 7 (1), ADR-0003 | A user reaches only the shares granted to them, by any spelling of share or name | `AuthorizationTest.eachUserSeesOnlyTheSharesGrantedToThem` |
| 7 (1) | A missing share and a forbidden one answer with the same bytes, for every request type | `AuthorizationTest.aMissingShareAndAForbiddenShareAnswerWithTheSameBytes` |
| 7 (1) | Unknown and inaccessible shares get the same answer, before any other check | `checksEveryRequestAgainstItsShare` |
| 7 (2) | A read-only grant refuses every change | `AuthorizationTest.aReadOnlyGrantAllowsReadingOnly` |
| 7 (2) | A read-only share refuses `UPLOAD`, `DELETE`, `RENAME`, `MKDIR` | `checksEveryRequestAgainstItsShare`, `AuthorizationTest.theServerAgreesWithAModelOnRandomRequests` |
| 7.2 | Files the protocol hides count in `used` and against the capacity | `AuthorizationTest.filesTheProtocolHidesStillCountAgainstTheShare` |
| 7.2 | `LIST_SHARES` | `checksEveryRequestAgainstItsShare`, `listsSizesBeyond32Bits` |
| 7.2 | `used` counts files at every depth, and nothing behind a link or junction | `foldersAreMadeListedMovedAndDeleted`, `AuthorizationTest.theServerAgreesWithAModelOnRandomRequests`, `aJunctionDoesNotCountAgainstTheShare` (Windows only); reference server `t_folders`, `t_junctions` (Windows only) |
| 7.3 | Paged listing in code point order, each file once, more than 255 files | `listsMoreThan255FilesInPages` |
| 7.3 | `LIST` of a folder: its entries with their `kind`, a folder's size 0; `NOT_FOUND` for a file or a missing folder | `foldersAreMadeListedMovedAndDeleted`, `AuthorizationTest.theServerAgreesWithAModelOnRandomRequests` |
| 7.3 | Sizes above 32 bits | `listsSizesBeyond32Bits` |
| 7.4 | `DELETE` and `RENAME` results; nothing replaced without `OVERWRITE` | `replacesAFileOnlyWhenAskedTo` |
| 7.4 `RENAME` (1–4) | Moves between folders; the checks in their order: `NOT_FOUND`, `INVALID_MOVE`, `NAME_UNAVAILABLE`, `ALREADY_EXISTS`; a folder never replaces or is replaced | `foldersAreMadeListedMovedAndDeleted`, `AuthorizationTest.theServerAgreesWithAModelOnRandomRequests` |
| 7.4 `MKDIR` (1–4) | `NOT_FOUND` without the parent (no `mkdir -p`), `ALREADY_EXISTS`, `NAME_UNAVAILABLE`; atomic | `foldersAreMadeListedMovedAndDeleted`, `AuthorizationTest.theServerAgreesWithAModelOnRandomRequests` |
| 7.4 `DELETE` (2, 3) | A folder with anything in it, hidden entries included, goes only with `RECURSIVE`; then everything goes, links and junctions removed and not followed; an empty folder goes without it | `foldersAreMadeListedMovedAndDeleted`, `noRequestFollowsALinkAtAnyLevel`, `noRequestEntersAJunctionAndADeleteLeavesItsTargetAlone` (Windows only); reference server `t_folders`, `t_junctions` (Windows only) |
| 7.4 `RENAME` (6) | Moving a folder is atomic | By inspection: one `rename(2)` (`Files.move` with `ATOMIC_MOVE`) |
| 7.5 (1, 2, 4) | Size announced; exactly the bytes from `offset`; digest of the whole file | `downloadAnnouncesSizeAndSendsADigestOfTheWholeFile` |
| 7.5 (3) | A download sees one version of a file that is replaced and deleted meanwhile | `aDownloadSeesOneVersionOfAFile`. On Windows the download keeps its version and the replacing upload is refused with `STORAGE_ERROR` (ADR-0006); the test expects that there |
| 7.5 (3) | A file written into in place during a download ends it with `STORAGE_ERROR`, not `END` | `aDownloadOfAFileWrittenIntoMeanwhileEndsWithAnError` |
| 7.5 (5–7), 7.6 (4) | The command-line client resumes a broken download and upload, and keeps a download only after its digest matched | `CliTest.aBrokenDownloadAndUploadContinueWhereTheyStopped`, `aDownloadIsKeptOnlyIfItsDigestMatches`, `ReferenceServerTest.aMisbehavingServerIsNotBelieved` |
| 7.5 (5–7) | The client verifies the digest, resumes, and keeps nothing that fails | `clientResumesADownloadAndChecksTheWholeFile`, `clientDoesNotAcceptATruncatedOrCorruptedDownload` |
| 7.5 (5) | The client stops at the announced size | `clientRefusesMoreDataThanAnnounced` |
| 7.6 | The staging folder is used only if it is a plain folder, never through a link or junction | `aStagingFolderReplacedByALinkIsNotUsed` |
| 7.6 | Upload and download round trip | `uploadThenDownloadRoundTripsBytesExactly` |
| 7.6 (1) | `FILE_TOO_LARGE`, `NOT_FOUND` (no such folder), `NAME_UNAVAILABLE` (a folder there), `ALREADY_EXISTS`, `BUSY` before any data; `QUOTA_EXCEEDED` when the disk has no room (the MAY) | `uploadsAreBoundedByTheDiskNotByAFileSize`, `refusesAnUploadThatBreaksItsOwnDeclaration`, `replacesAFileOnlyWhenAskedTo`, `anUploadInProgressIsInvisibleToOtherRequests` |
| 7.6 (2) | Reservation is atomic: parallel uploads never exceed the capacity | `AuthorizationTest.parallelUploadsNeverExceedTheCapacity` |
| 7.6 (2, 6, 9), 7.2 | A reservation is held while an upload is open or kept, released when it fails, and counted in `used` | `AuthorizationTest.aReservationIsHeldWhileAnUploadIsOpenAndReleasedWhenItFails`, `anInterruptedUploadKeptForResumeKeepsItsReservation` |
| 7.6 (2), 7.2 | Replacing a file reserves only the difference, also in a full share; an upload whose file was renamed away is refused after `END` when the whole size has no room, and the connection goes on | `AuthorizationTest.replacingAFileNeedsRoomOnlyForTheDifference`, `aReplacementWhoseFileWasRenamedAwayIsRefusedWhenThereIsNoRoom` |
| 7.6 (4) | An `UPLOAD` that is refused leaves a kept partial upload as it was | `AuthorizationTest.aRefusedUploadLeavesAKeptPartialUploadAsItWas` |
| 7.6 (4) | An approved upload discards the principal's partial uploads of other sizes to that name, and nobody else's | `AuthorizationTest.aPartialUploadOfAnotherSizeIsDiscardedWhenTheNameIsUploadedAgain` |
| 7.6 (4, 9) | Resume from what the server holds; none without `RESUME` | `resumesAnInterruptedUpload`, `startsOverWhenResumeIsNotAskedFor` |
| 7.6 (5) | `DATA` beyond the size, `END` before it, and empty `DATA` are malformed | `refusesAnUploadThatBreaksItsOwnDeclaration` |
| 7.6 (6, 10) | A wrong digest is `HASH_MISMATCH`; nothing is stored or kept | `refusesAnUploadThatBreaksItsOwnDeclaration`, `aResumedUploadOfAChangedFileIsRefusedAndDiscarded` |
| 7.6 (7) | A file appears only when complete | `resumesAnInterruptedUpload`, `anUploadInProgressIsInvisibleToOtherRequests` |
| 7.6 (7) | Content, then the folder holding the new name, flushed before `OK` (also after `RENAME`, `MKDIR`, `DELETE`) | By inspection: `FileChannel.force` on the file, then `FileServer.flushFolder` on macOS and Linux; Java can't flush a folder on Windows. A power cut can't be simulated in a test |
| 7.6 (8) | A name taken by a folder during an upload is `NAME_UNAVAILABLE`, with or without `OVERWRITE` | `ProtocolTest.aNameTakenByAFolderDuringAnUploadIsUnavailableNotExisting` |
| 7.6 (8) | A file created during an upload is not replaced | `aFileCreatedDuringAnUploadIsNotReplaced` |
| 8 (1, 2) | Fatal errors close; request errors don't; errors after `END` don't | all of the above (`expectError(…, fatal)` then `expectClosed` or `PING`) |
| 8 (3) | The client treats an unknown code as a failure and obeys `fatal` | `clientDoesNotAcceptATruncatedOrCorruptedDownload` |
| 8 (5) | Every error and every silent close is logged with its reason, peer text escaped | `logsTheReasonForEveryError` |
| 8 (6) | Each error's *Retry* | By inspection: neither client repeats a failed request on its own; an interrupted transfer resumes when it is started again |
| 9 | Idle timeout, and `PING` restarting it | `closesAnIdleConnection` |
| 9 | A frame must arrive whole within the frame time | `closesAFrameThatTricklesIn` |
| 9 | A stalled upload is closed and kept for resume | `closesAnUploadThatStallsAndKeepsItForResume` |
| 9 | A transfer below the minimum rate is cut off | `cutsOffATransferBelowTheMinimumRate` |
| 9 | A download whose client stops reading is closed | `closesADownloadWhoseClientStopsReading` |
| 9 | A client that hangs up mid-download, or stalls inside a frame, holds up no one else | `oneClientHangingUpOrStallingDoesNotHoldUpOthers` |
| 9 | As many clients as the connection limit transfer at once | `servesManyClientsAtOnce` |
| 9 | A partial upload older than the retention time is removed at start; a newer one is kept | `staleUploadsAreClearedAtStartAndFreshOnesKept` |
| 9 | A peer that never sends `HELLO` is closed | `answersNothingToAPeerThatIsNotPortus` |
| 10, brief | Only TLS records on the wire; names, content, user and magic not readable | `TlsTest.onlyTlsRecordsCrossTheWire` |
| 10, brief | A byte changed in transit is rejected, in either direction and in the handshake | `TlsTest.aByteChangedOnTheWireIsRejected` |
| 10, brief | A recorded connection sent again does nothing | `TlsTest.aReplayedConnectionIsRejected` |
| ADR-0001 | The program serves the protocol inside TLS and nothing else, on the address `listen` names; any other option is refused | `TlsTest.theProgramServesOnlyTlsAndOnlyThisMachineUnlessTold` |
| ADR-0002 | A changed server key is refused before anything is sent, with both fingerprints | `TlsTest.aChangedServerKeyIsRejectedBeforeAnythingIsSent` |
| ADR-0002 | First contact asks, shows the fingerprint, remembers only a "yes" | `TlsTest.asksOnFirstContactAndRemembersTheAnswer`, `TlsTest.thePromptShowsTheFingerprintAndTakesOnlyYes` |
| ADR-0002 (8), 9 | Unidentified connections are limited; failing sources are banned with backoff | `TlsTest.limitsConnectionsThatHaveNotIdentifiedThemselves`, `TlsTest.bansAnAddressAfterRepeatedFailedHandshakes`, `TlsTest.throttleBansASourceThatKeepsFailing` |
| ADR-0002 (10, 11) | Keys are private files, 600,000 iterations in all three places, never overwritten | `TlsTest.keysAreStoredPrivateAndSlowToGuess` |
| ADR-0002 (10) | The server program refuses a readable passphrase file, and serves with a private one | `TlsTest.theServerProgramServesOverTlsAndRefusesALoosePassphraseFile` |
| ADR-0002 (6) | A key revoked during an upload or a download is cut off; nothing is stored | `AuthorizationTest.aKeyRevokedDuringAnUploadLosesTheUpload`, `aKeyRevokedDuringADownloadGetsNoMore` |
| ADR-0003 | A rejected configuration is an alert and an audit entry; a read-write grant to everyone is warned about | `AuthorizationTest.aRejectedConfigurationIsAnAlertAndAnAuditEntry` |
| Audit | Every connection, operation and refusal is recorded with user and key; changes to the record are detected at the line | `AuthorizationTest.theAuditLogRecordsWhoDidWhatAndDetectsChanges` |
| Audit | No upload, delete or rename happens while the audit log can't be written; reads continue with an alert | `AuthorizationTest.nothingIsChangedWhileTheAuditLogCannotBeWritten` |
| Audit | A last entry cut short by a crash is recovered; earlier damage is refused | `AuthorizationTest.aLogCutShortByACrashIsRecoveredAndEarlierDamageIsNot` |
| Audit | Anchors kept elsewhere show entries removed from the end and a rewritten log | `AuthorizationTest.anchorsShowEntriesRemovedFromTheEndOrALogRewritten` |
| Audit | An anchor file that can't be written never delays or refuses a request; it is an alert and an audit entry, and anchors resume in order | `AuthorizationTest.aHungAnchorTargetDoesNotStallRequests` |
| Audit | The head is anchored on a timer when it has moved, and not when it hasn't | `AuthorizationTest.anchorsFollowTheHeadOnATimer` |
| whole document | The Java client and a server written from this document alone, by an author who never saw the Java, agree on a full session, on resume, and inside TLS; and that server records no rule broken by the client | `ReferenceServerTest` (6; needs python3, and openssl for TLS) |

## Checked the other way

Fifty-two deliberate bugs were put into the codec, the server, TLS and key handling,
authorization, the audit log, folders and the command-line client, one at a time. Each made a
named test or `make check-decoders` fail; where one didn't at first, the test was extended
until it did. One can't be caught everywhere: a folder entered under a hidden spelling, which
no valid path reaches on Linux. Its test runs only where the filesystem equates spellings
(APFS).

## Not implemented

| Section | Requirement |
|---|---|
| 3 (5) | Treating an end of stream without `close_notify` as a failure, as a rule of its own. Covered in effect: every transfer ends with `END` and a digest |

## Implemented but weaker than it should be

- `LIST` reads the whole folder for every page. Correct, and slow for very large folders.
- Usage is counted by walking the whole share on every upload and every `LIST_SHARES`. It can't
  drift from what is on disk, and it is slow for shares of many files and folders.
- Paths are checked one segment at a time and then used by path: Java has no `openat` with
  `O_NOFOLLOW`, so a process on the server that swaps a checked folder for a link between the
  check and the use is not stopped (threat model, T5). A client can't make links.
- Moving a folder checks that `to` is free and then renames; `rename(2)` replaces an empty
  folder, so one made at `to` in that instant, by another program or by a `MKDIR` on another
  connection, would be replaced.
- A recursive delete counts first and then deletes; it is not atomic (as the spec says).
- A missing share and a forbidden one are the same bytes and the same code path; whether they
  take measurably different time has not been measured.
- Audit entries carry their detail as one text field, the same sentence the server log has,
  not as separate fields for share and name.
- Anchors protect the audit log's end only if they are kept where the server can't write, and
  nothing checks that ([threat-model.md](threat-model.md), accepted risks).
- Where the filesystem has no hard links, "do not replace" falls back to a check followed by a
  rename, which another program on the server could race.
- `SSLSocket.close()` waits for a write that is blocked, so a peer that stops reading could
  hold a connection open through any timeout that closes the TLS socket. The server therefore
  accepts plain TCP connections, layers TLS on them, and closes the TCP socket when it has to
  end a connection. Found when `closesADownloadWhoseClientStopsReading` was moved to TLS and
  failed. The client library has no such guard on its own side.
