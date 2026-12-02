# ADR-0005: The container image: a two-module runtime, no shell, not root

- Status: Accepted
- Threats: E3, T5, I3, D1 in [threat-model.md](../threat-model.md)
- Related: ADR-0002 (decision 10, the passphrase as a Docker secret), ADR-0004 (the daemon)

## Decision

1. **Two stages.** The first compiles `protocol` and `server` with the Makefile's settings
   (`--release 21 --limit-modules java.base`) and builds a runtime with `jlink`. The second holds
   that runtime and the classes, nothing else: not the workbench, the client or the tests.
2. **The runtime holds `java.base` and `jdk.crypto.ec` only** (about 39 MB). The server compiles
   against `java.base`, but on Java 21 Ed25519 and X25519 are provided by `jdk.crypto.ec`; a
   runtime of `java.base` alone fails with "Ed25519 KeyPairGenerator not available".
3. **Base image: `gcr.io/distroless/base-nossl-debian12:nonroot`**: glibc, and no shell, package
   manager, OpenSSL or locale. The server's TLS is Java's own, so an OpenSSL in the image would
   only be something to scan and patch; `distroless/cc-debian12` was replaced for carrying one.
   Two things come from `debian:12-slim`, the same release and so the same C library: the C++
   runtime libraries (libgcc, libstdc++), copied only if `ldd` says the runtime needs them, and
   the `C.UTF-8` locale, the folder `/usr/lib/locale/C.utf8` from `libc-bin` (glibc does not build
   it in). The image sets `LC_ALL=C.UTF-8`, without which the server refuses to start. The build
   fails if the runtime needs any other shared library. `distroless/java-base-debian12` was
   rejected: it carries fontconfig, freetype, harfbuzz, libpng, libjpeg and more for desktop
   Java, which this server never loads and which carried most of the scanner's findings. Alpine
   was rejected for musl and its locale; plain `debian:12-slim` for its shell and package manager.
4. **Not root.** The image's user is distroless's `nonroot` (65532). Compose runs it as the owner
   of the mounted files (`PORTUS_UID`, `PORTUS_GID`), so the key and passphrase can be readable by
   that user alone, which the server requires. For a file secret under Compose, the file's own
   owner and mode are what the container sees.
5. **Restricted at run time** (`deploy/compose.yaml`, and the same flags in `DockerTest`): a
   read-only root file system with a tmpfs `/tmp`, all capabilities dropped, `no-new-privileges`.
   The JVM runs with `-XX:-UsePerfData`, so it writes nothing outside `/tmp`. Writable: `/state`
   (the audit log and anchors) and `/data` (the shares). Read-only: `/config` and the secret.
6. **Health** is the server's own `--health` (ADR-0004, decision 8), every 60 s, as the image's
   `HEALTHCHECK`. It needs a `health-key` in the configuration.
7. **Stop:** Docker's SIGTERM, then the server's stop (5 s of grace inside Compose's 10 s); exit
   status 143.
8. **Scanning.** `make docker-scan` runs hadolint, syft (an SBOM) and Trivy from their own images.
   Trivy fails the scan on HIGH or CRITICAL findings that have a fix upstream; findings with no
   fix are recorded, not gated. A finding in the base fails the scan until the base is rebuilt,
   even where the server doesn't use the library; no exceptions are recorded.

## Pinning

The Dockerfile names its base images by tag. A tag can be moved to other contents; a digest
can't. To pin, run `docker buildx imagetools inspect <image> --format '{{json .Manifest.Digest}}'`
for each and pass them as build arguments (`--build-arg BUILD_IMAGE=eclipse-temurin:21-jdk@sha256:…`)
or write them into the `ARG` lines. Pin `debian:12-slim` together with `base-nossl-debian12`: the locale
and the C++ libraries must match its C library. Pinning makes every base-image fix a deliberate update.

## Verification

`make docker-test` (`DockerTest`) builds the image and checks, from outside it:

- the user is 65532, `LC_ALL` is `C.UTF-8`, the health check and port are declared, and the
  image is under 150 MB;
- there is no shell and no OpenSSL, and the runtime holds exactly `java.base` and `jdk.crypto.ec`;
- `--check-config` passes inside the image, and a passphrase readable by others is refused;
- it runs read-only, without capabilities, as the given user;
- a whole session works through it: TLS, the pinned key, a 3 MB file under a non-ASCII name,
  stored on the host as the host's user;
- it becomes healthy; `docker stop` exits 143, and the audit log verifies, ends with
  `SERVER_STOP` and is anchored; after `docker start` the same key answers;
- `deploy/compose.yaml` is valid.

On Docker Desktop for macOS, a mode changed on the host may not be what a container started soon
after sees, so the test mounts a file that is loose from the start.
