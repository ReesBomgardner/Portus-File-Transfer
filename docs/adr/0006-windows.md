# ADR-0006: The server and clients on Windows

- Status: Accepted
- Threats: T4, T12, D3 in [threat-model.md](../threat-model.md)
- Related: ADR-0002 (decision 10, private key and passphrase files), ADR-0004 (the daemon),
  [protocol.md](../protocol.md) section 5.1, rule 8

## Context

Three things that hold on macOS and Linux don't hold on Windows:

- Some names are not ordinary files there. `a:b` writes an alternate data stream of `a`, hidden
  from listings and not counted against the share; `NUL` is a device; `a.` is stored as `a`.
- "Readable by its owner alone" is an access list, not a mode.
- A leading dot hides nothing.

## Decision

1. **Run directly on Windows, not in Docker Desktop.** In a Docker volume the files are out of
   reach of the rest of the machine, and a bind mount brings Windows' name rules back anyway.
   The image is the way to run on Linux.
2. **Rule 8 where Windows' rules apply.** `Names.whyNotOnWindows` refuses `<>:"|?*`; the device
   names (`CON`, `PRN`, `AUX`, `NUL`, `COM0`–`COM9`, `LPT0`–`LPT9` and their superscript forms),
   with or without an extension, in any case; and a trailing dot or space. It applies on
   Windows, or anywhere when `-Dportus.windowsNames=true` is set, so other systems' tests check
   it; nothing turns it off on Windows. A server under these rules answers `INVALID_NAME` with the
   reason. The workbench and the client on Windows never turn such a name from a server into a
   local file. A Linux or macOS server still accepts them, as the specification allows.
3. **Private means an access list naming only the owner, the account running Portus, SYSTEM
   and Administrators.** The account running Portus counts because a file made from an
   Administrator window is owned by Administrators, not by the person who made it.
   `Identity.requirePrivate` reads the access list and refuses anyone else with read or write
   access, naming them, with the `icacls` command that fixes it. Entries that only pass to
   children, deny entries and attribute-only access don't count. `Identity.makePrivate` gives
   keys and the audit log an access list with the owner, and the account running Portus when
   that is someone else. SYSTEM and Administrators are
   matched by their English names; on another language's Windows a private file may be refused
   wrongly, which would be reported, never silent.
4. **Junctions are links.** The JDK reports a junction as a folder that is also "other", not as a
   link. Any folder that is a reparse point is treated as a link everywhere a folder is entered
   or walked (ADR-0003, decision 4).
5. **The staging folder is hidden** with the Windows attribute when the server creates it.
6. **A file open in another program can't be replaced** on Windows. Such an upload is refused
   with a message that says why, and can be sent again once the program lets go.
7. **PowerShell scripts, not `make`** (`tools/windows/`). They build, test and run as the
   Makefile does, with the same pinned FlatLaf checksum. Paths go into javac argument files with
   forward slashes, so no backslash is read as an escape.
8. **Starting at sign-in through Task Scheduler**, as the user, with output appended to
   `server.log`. A Windows service wrapper was rejected for one machine.
9. **Packaging is a zip of a `jpackage` app image** (ADR-0007). An `.msi` needs the WiX Toolset.

## Consequences

- Tests that make a file private, or loose, do it through `TestKeys.makePrivate` and
  `TestKeys.makeReadableByOthers`: POSIX modes, or an access list adding the Users group. A
  refusal is accepted as naming either `chmod 600` or `icacls`.
- Java can't read a link count or flush a folder on Windows, so there hard-linked files are
  always served (T10) and a name changed just before a power cut can be lost
  ([protocol.md](../protocol.md) 7.6, rule 7).
- The reference server's Python is `-Dportus.python` (default `python3`); `test.ps1` finds
  `python` or `python3` and skips the Microsoft Store placeholder.

## Verification

- On any system: `WindowsRulesTest` (the names, the access-list rule, `makePrivate`),
  `ProtocolTest.aServerUnderWindowsRulesRefusesNamesWindowsCanNotHold` and
  `WorkbenchEngineTest.onWindowsANameWindowsCanNotHoldIsNeverDownloaded`.
- On Windows: `tools\windows\test.ps1`, where every skip states its reason, including the
  junction tests that run only there; `server.ps1 -CheckConfig` with Windows paths.
