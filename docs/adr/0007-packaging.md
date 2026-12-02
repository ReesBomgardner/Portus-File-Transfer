# ADR-0007: Packages with their own Java

- Status: Accepted
- Related: ADR-0005 (the container image builds its runtime the same way), ADR-0006 (Windows)

## Context

Running from source needs a JDK and `make`. An app started from Finder or the Start menu must
run with nothing else installed.

## Decision

1. **Each package carries its own Java runtime, made by `jlink`.** The modules come from
   `jdeps --print-module-deps`: the workbench needs `java.base`, `java.desktop` and `java.prefs`;
   the server, client and keygen need `java.base`. `jdk.crypto.ec` is added by hand on JDKs that
   still have it, because it is loaded as a provider and `jdeps` can't see that.
2. **Two packages per system:**
   - **the app**, made by `jpackage`: a `.dmg` on macOS, an app folder in a zip on Windows, an
     app folder in a `.tar.gz` on Linux;
   - **the command-line tools**: `portus`, `portus-server`, `portus-keygen` and `portus-audit`,
     with a smaller runtime. Native commands stay in it, because keygen runs `keytool`.
3. **Each runtime is checked before anything is packaged.** `PackageSmoke` runs with the packaged
   runtime, not the JDK: the tools runtime makes keys, serves over TLS 1.3, and uploads, lists and
   downloads a file; the app runtime starts the bundled server and lists it over TLS, then loads
   FlatLaf and the preferences. A missing module fails the build, not a user's start.
4. **The icon is the one the workbench draws**, exported by `IconExport`: an `.icns` on macOS
   (through `iconutil`), an `.ico` with PNG images on Windows, a PNG on Linux, so the app's icon
   and the window's can't differ. The `.dmg`'s volume gets it too; without it, `jpackage` shows
   Java's mascot.
5. **Versions.** `jpackage` on macOS refuses an app version whose first number is 0. Builds are
   named `…-VERSION-preview…` unless built with `LABEL=` (empty), as a release is.
6. **Unsigned.** The first start needs Open Anyway on macOS (System Settings ▸ Privacy &
   Security) and Run anyway on Windows (More info). Each release lists the SHA-256 of every
   file in `SHA256SUMS`.
7. **Releases are built twice.** `make release` builds the packages twice with one fixed time,
   records which files came out identical (`repeat.txt`), then writes `SHA256SUMS` and an SBOM.
8. **Linux gets an app folder, not an installer.** No `.deb` or `.rpm`: a `.tar.gz` runs on any
   distribution. The app's bundled server needs a UTF-8 locale, which Linux desktops set;
   started without one, it says so and does not start. The tools set `LC_ALL=C.UTF-8` when none
   is set. macOS always uses UTF-8 for file names, and Windows is exempt.

## Verification

- `make package` builds both packages, and both `PackageSmoke` checks pass.
- `make release` writes `repeat.txt`: what came out identical when built twice.
- On a Mac with no JDK, the app installed from the `.dmg` and started from Finder connects to its
  bundled server and uses the same bundled folder as `make run-workbench`.
- On Windows, `tools\windows\package.ps1`, unzipped elsewhere: `Portus.exe` and
  `tools\bin\portus.cmd` start.
- On Linux, `make package` passes both `PackageSmoke` checks, and the app from the `.tar.gz`
  starts and connects to its bundled server (on a virtual display, 2026-12-01). It has not yet
  been used on a Linux desktop.
