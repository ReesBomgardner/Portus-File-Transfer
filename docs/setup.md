# Setting up

One computer shares its folders; every other device connects to it with a key of its own.
There are no passwords, and nothing is reachable until you add a device and give it a folder.

## 1. Install

| Machine | Install |
|---|---|
| Mac | Open the `.dmg` and drag Portus to Applications. The app isn't signed, so the first start needs System Settings ▸ Privacy & Security ▸ Open Anyway. |
| Windows | Unzip `Portus-…-windows-x64.zip` and open `Portus\Portus.exe`. The app isn't signed, so Windows shows "Windows protected your PC": More info ▸ Run anyway. |
| Linux | Unpack `Portus-…-linux-x64.tar.gz` (`tar xzf FILE`) and run `Portus/bin/Portus`. It needs a UTF-8 locale, which desktops set. |

None needs Java installed. To check a download, compare it with its line in the release's
`SHA256SUMS` (`shasum -a 256 FILE` on a Mac, `sha256sum FILE` on Linux, `Get-FileHash FILE` in
PowerShell).

## 2. Share a computer from the app

On the computer that keeps the files:

1. Settings (⌘, on a Mac, File ▸ Settings… on Windows) ▸ Sharing ▸ **Share This Computer**.
2. Choose a passphrase for the server's key. It is asked for each time sharing is turned on,
   and not stored.
3. Leave "Devices on your home network" selected. Note the **Address** (`192.168.4.34:3443`) and
   the **Server key**.
4. Windows asks whether to allow Portus on networks: allow it on private networks.

Sharing runs while the app is open. Quitting asks first if a device is connected, then stops.

## 3. Add a device

On the device:

1. Settings ▸ This Device's Key ▸ **Make a New Key…**: a name for the device and a passphrase.
2. **Copy** the line it shows (`SHA256:… rees-laptop`). It isn't secret.

On the sharing computer:

3. Settings ▸ Sharing ▸ **Add Device…**, and paste the line. The device can read and write This
   Computer's folder; change that per folder in its row.

## 4. Connect, and compare the key once

On the device, choose the server list ▸ type the address ▸ Connect. The first time, it shows
the server's key and asks. Compare it with **Server key** on the sharing computer, and trust it
only if every character matches. That first connection is the one moment someone in between
could put their own key in its place; after it, a different key is refused before anything is
sent.

Or skip the comparison: copy **Pairing code** on the sharing computer, send it to the device
over something you trust, and paste it into the address field. The device then trusts that key
from its first connection, and no other.

## 5. Remove a device, or replace a key

- **A device lost or no longer used:** Sharing ▸ select it ▸ Remove. Within a second it is cut
  off, transfers included.
- **A device's key lost:** make a new one on that device (step 3), add it, and remove the old one.
- **The server's passphrase forgotten, or its key possibly copied:** Sharing ▸ Server key ▸
  **Replace…**. Every device then refuses the server until it accepts the new key: on each, remove
  the server from the server list (×), connect again, and compare the new key as in step 4.

## A server without a screen

`portus-server` runs the same server from the command-line tools (`portus-tools-…` in each
release), from two files: `portus.conf` and `authorized_keys`. The app keeps its sharing
settings in the same two files, in its data folder (`sharing/`), so `portus-server` can run
what the app set up.

```sh
portus-keygen server.p12 server         # the server's key: asks for a passphrase, prints its fingerprint
portus-keygen rees-mac.p12 rees-mac     # a device's key: also prints its line for authorized_keys
```

`portus.conf`:

```
listen          127.0.0.1:3443     # 0.0.0.0:3443 to accept connections from the network
key             server.p12         # paths are relative to this file
passphrase-file passphrase         # optional; without it the server asks on the terminal
authorized-keys authorized_keys
audit-log       audit.log
audit-anchor    anchors.txt
limit keep-free 10G                # optional (default 1G)

share    my-files  data/me          # a folder
capacity my-files  5G               # optional limit on its total size
share    public    data/public
grant    rees-mac  my-files  rw     # only rees-mac can use my-files
grant    *         public    ro     # every device can read public
```

```sh
portus-server --config=portus.conf --check-config   # reads everything it names; says PROBLEM or WARNING
portus-server --config=portus.conf                  # prints its key's fingerprint and a pairing code, then serves
portus --key=rees-mac.p12 HOST 3443                 # the client: shares, ls, get, put, mkdir, rm, mv
portus --key=rees-mac.p12 'portus://HOST:3443#SHA256:…'   # the same, trusting the key in the pairing code
portus --forget HOST 3443                           # after the server's key was replaced on purpose
```

A file with more than one name (a hard link) isn't served unless its share has a line
`hard-links NAME allow`: another name can be a file outside the share, linked in by anyone who
can write into the share on the server. Allow it for a share only you write to, such as a media
library whose download tools link files into it. Windows doesn't let Java see hard links, so
there they are always served.

A device reaches only the shares granted to it. Changes to shares, grants and `authorized_keys`
apply to the next request, with no restart; a key removed from `authorized_keys` is cut off
within a second, open connections included. The other settings apply at the next start. Every
connection and operation goes into the audit log, each entry chained to the one before by
SHA-256; `portus-audit verify audit.log --anchors=anchors.txt` checks it. If the log can't be
written, changes are refused until it can.

On Windows, [`tools/windows/README.md`](../tools/windows/README.md) covers the firewall and
starting at sign-in. [`deploy/compose.yaml`](../deploy/compose.yaml) runs the server in Docker,
read-only, with the passphrase as a Docker secret. The client and the app share the list of
trusted server keys (`~/.config/portus/known_servers`).

## Backups and recovery

| What happened | What to do |
|---|---|
| The shared folders are lost | Restore them from a backup: this is what the backup is for |
| The server key or its passphrase is lost, or the key may have been copied | Replace the key (step 5). Every device refuses the server until it forgets the old key and trusts the new one |
| The server is reinstalled | Restore `server.p12`, its passphrase, `authorized_keys`, `portus.conf`, `audit.log` and `anchors.txt` before it starts: devices notice nothing. Without the old key, it is a lost key |
| A device's key is lost | Make a new one on the device, add it, remove the old one (step 5) |
| A device may be in someone else's hands | Remove its key (step 5): it is cut off within a second, transfers included. Then check the audit log for what it did |
| A device's key was removed by mistake | In the app, add the device again with its key line (step 3) and give it its folders. On a server without a screen, put its line back in `authorized_keys`; its grants are still in `portus.conf`. Either way it can connect at its next request, with nothing to restart |
| `audit.log` or `anchors.txt` is lost | The record of who did what. Keep a copy of `anchors.txt` elsewhere, pulled by another device ([threat model](threat-model.md), R2): it is what shows the log wasn't cut short or rewritten |

Don't keep a key and its passphrase in the same unencrypted backup.

## What a confirmed change means

**Files changed during a download.** A file Portus replaces or deletes meanwhile doesn't affect
the download: it goes on from the file it opened. The same holds for another program that
replaces a file by renaming over it (on Windows, a file being downloaded can't be replaced). A
program that writes into the file in place changes its size or time, and the download then ends
with an error instead of confirming a mix of two versions; only a program that also sets the old
time back would go unnoticed.

**After a power cut.** An upload, rename, new folder or delete is answered only after it is
written: the file's content and then the folder that holds its name are flushed to the disk. That
reaches the drive on macOS and Linux; on macOS not past the drive's own cache, and on Windows the
folder can't be flushed from Java, so a name changed just before a power cut can be lost there.
An upload cut off by a crash is kept for resume, like one cut off by the network.

**What counts against a share's capacity.** The size of every file in it at any depth, links and
junctions not followed, including files the protocol hides and files put there by other
programs (counted at the next upload), plus the declared size of every upload in progress or kept
for resume. A file with two names counts once for each, and a sparse file at its full size.
Separately, every upload must leave `limit keep-free` of the disk actually free. Two shares on one
disk don't reserve room against each other: if one fills the disk first, the other's upload fails
and is kept for resume.
