# Windows

PowerShell scripts that do what the Makefile does, for a Windows PC. They need a JDK 21 or
newer (set `JAVA_HOME` to it, or put its `bin` folder on `PATH`). Python 3 is optional: without
it, the tests against the reference server say "skip".

Run each script from PowerShell in the repository folder:

```powershell
powershell -ExecutionPolicy Bypass -File tools\windows\test.ps1
```

`-ExecutionPolicy Bypass` applies to that one run. It is needed because Windows blocks
unsigned scripts by default.

| Script | Does | Like |
|---|---|---|
| `build.ps1` | builds everything into `build\` (deleting the previous build first) | `make` |
| `test.ps1` | builds, runs the test suite, writes a transcript to `build\windows-test-<date>.txt` | `make test` |
| `keygen.ps1 -File <key.p12> [-Name <name>]` | creates a key readable by you alone, prints its fingerprint | `make keygen` |
| `server.ps1 -Config <portus.conf>` | runs the server; add `-CheckConfig` or `-Health` | `make run-server` |
| `cli.ps1 -Key <key.p12> -Server <address> [-Port 3443] [command]` | the Portus CLI | `make connect` |
| `workbench.ps1 [-Server <address:port>]` | the Portus workbench | `make run-workbench` |
| `start-at-logon.ps1 -Config <portus.conf>` | starts the server when you sign in (Task Scheduler); `-Remove` takes it away | none |
| `bench.ps1 -Mac <address> -User <name> -Portus <portus.cmd>` | times Portus, scp and rsync against a Mac, for [testing.md](../../docs/testing.md) | none |

`server.ps1`, `cli.ps1`, `keygen.ps1` and `workbench.ps1` build only when there is no build or a
source file is newer than it, as `make` does. `build.ps1`, `test.ps1` and `package.ps1` always
rebuild: don't run them while a server or the workbench started from this folder is running.

Each script prints which Java it uses and whether it found it through `JAVA_HOME` or `PATH`, and
warns if it isn't Java 21. A terminal inside an IDE may have its own `JAVA_HOME`.

## Setting up the server on this PC

One folder holds the server's own files. One folder is the share. Both are in your user folder,
which only you, SYSTEM and Administrators can read by default. That is what the server checks
for its key and passphrase.

1. Make the folders, for example `C:\Users\<you>\Portus` for the server and
   `C:\Users\<you>\Portus Files` for the share.
2. Create the server's key and your Mac's key:
   ```powershell
   powershell -ExecutionPolicy Bypass -File tools\windows\keygen.ps1 -File C:\Users\<you>\Portus\server.p12 -Name server
   ```
   Create the Mac's key on the Mac with `make keygen FILE=me.p12 NAME=<you>`. It prints an
   `authorized_keys` line.
3. In `C:\Users\<you>\Portus`, create:
   - `passphrase.txt`: the server key's passphrase, on one line;
   - `authorized_keys`: the line the Mac's keygen printed;
   - `portus.conf`:
     ```
     listen          0.0.0.0:3443
     key             server.p12
     passphrase-file passphrase.txt
     authorized-keys authorized_keys
     audit-log       audit.log
     audit-anchor    anchors.txt

     share    files  C:\Users\<you>\Portus Files
     grant    <you>  files  rw
     ```
     Relative paths are relative to `portus.conf`. A share's path runs to the end of its line, so
     spaces are fine.
4. Check it:
   ```powershell
   powershell -ExecutionPolicy Bypass -File tools\windows\server.ps1 -Config C:\Users\<you>\Portus\portus.conf -CheckConfig
   ```
   A key or passphrase file that others can read is refused. The error gives the `icacls`
   command that fixes it.
5. Let only the server in, before its first start. In an administrator PowerShell, check that
   your home network is Private (`Get-NetConnectionProfile`; if it says `Public`,
   `Set-NetConnectionProfile -Name '<network>' -NetworkCategory Private`), then allow the JDK's
   `java.exe` on TCP 3443 from your own network only:
   ```powershell
   New-NetFirewallRule -DisplayName 'Portus server' -Direction Inbound -Action Allow -Profile Private `
     -Program 'C:\Program Files\Eclipse Adoptium\jdk-21.<version>-hotspot\bin\java.exe' `
     -Protocol TCP -LocalPort 3443 -RemoteAddress LocalSubnet
   ```
   Use the path the scripts print (`Java 21 at ...`). Don't rely on the window Windows shows when
   a program first listens: what it creates lets that `java.exe` accept anything, on every port,
   TCP and UDP. If that window appears anyway, the server is running another `java.exe` than the
   rule names. A JDK update installs into a new folder, so update the rule's `-Program` after one
   (`Set-NetFirewallApplicationFilter`), or the server can't be reached.
6. Start it with `server.ps1 -Config ...`. The server prints its key fingerprint. Compare it with
   what the Mac shows on first connect.
7. To start it at every sign-in, after one `build.ps1`:
   ```powershell
   powershell -ExecutionPolicy Bypass -File tools\windows\start-at-logon.ps1 -Config C:\Users\<you>\Portus\portus.conf
   ```
   Its output, alerts included, goes to `server.log` beside `portus.conf`. If Windows asks for
   administrator rights, run that one command from an administrator PowerShell.

## Sharing from the app instead

The app can be the server while it is open (Settings ▸ Sharing; see [docs/setup.md](../../docs/setup.md)). The
firewall rule is the same as step 5, for the app's own program, which is what listens:
```powershell
New-NetFirewallRule -DisplayName 'Portus app sharing' -Direction Inbound -Action Allow -Profile Private `
  -Program '<where you unzipped it>\Portus\Portus.exe' -Protocol TCP -LocalPort 3443 -RemoteAddress LocalSubnet
```
Make it before turning sharing on, for the reason in step 5. Run the app or `server.ps1`, not
both: they use the same port.

## Things to know

- **A stopped upload keeps its disk space for up to a day.** The part received is kept in the
  share's hidden `.portus-staging` so the upload can resume, and the finished file appears in
  one step. It is removed when the server starts
  more than 24 hours later (`limit partial-retention`), or when the same file is uploaded again.
- **A browser can get your own computer banned for a while.** The server bans an address after
  repeated failed handshakes, for 60 seconds and twice as long each time. A browser tab open on
  `http://<server>:3443` keeps reconnecting and counts, so it bans the client on the same
  computer, or behind the same router. Close the tab, then wait or restart the server.
- **Links lead nowhere.** A symbolic link or a junction (`mklink /J`) inside a share is not
  listed and is never followed or entered. To share another folder, add it as its own share.
  For the same reason, a share inside a OneDrive folder shows only the files OneDrive keeps as
  ordinary files on this PC.
- **Only you should be able to change a share's folder on this PC.** The server keeps clients
  inside a share, but a program or another account that can write into the folder itself can
  slip a link in at the right moment ([threat model](../../docs/threat-model.md), accepted risks).
- **A file that is open can't be replaced.** An upload that would replace a file another
  program is reading is refused; send it again once that program lets go.

## The packaged app and tools

`package.ps1` builds `Portus-<version>-windows-x64.zip`, with its own Java.
- **The packaged server runs its own `java.exe`**, under `tools\runtime\bin\` where you
  unzipped it, which the rule above does not cover. Give it its own rule (same command, that
  `-Program`). Such a rule doesn't change when the JDK on the PC is updated.
- **It is unsigned.** Opened after a download, Windows shows "Windows protected your PC ...
  Unknown publisher". "More info" then "Run anyway" opens it. Where Smart App Control is on
  (often on a fresh Windows 11), an unsigned app is blocked with no way to run it.

## What is different on Windows

Names Windows can't hold (`a:b`, `NUL`, a trailing dot) are refused, private files are checked
by their access list, and hard links aren't detected: [ADR-0006](../../docs/adr/0006-windows.md).
