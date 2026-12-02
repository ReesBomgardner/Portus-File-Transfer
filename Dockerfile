# The file server as a container image (ADR-0005).
#
#   docker build -t portus-server .
#   make docker-test        builds it and checks the image as it runs (test/portus/DockerTest.java)
#
# The build stage compiles the server and makes a Java runtime holding only the two modules it
# uses (jlink). The image is that runtime and the compiled classes on a base image with the C
# library and nothing else (no shell, no package manager, no OpenSSL, no fonts or image
# libraries), plus whatever other shared library the runtime needs, run as a user that is not
# root.
#
# Base images are named by tag here. Pin them by digest before relying on the image: see
# docs/adr/0005-docker-image.md ("Pinning").

ARG BUILD_IMAGE=eclipse-temurin:21-jdk
ARG RUNTIME_IMAGE=gcr.io/distroless/base-nossl-debian12:nonroot
# The same Debian release, and so the same C library, as the runtime image: the source of the
# C.UTF-8 locale and of the shared libraries the runtime image lacks.
ARG DEBIAN_IMAGE=debian:12-slim

# ---------------------------------------------------------------- build
FROM ${BUILD_IMAGE} AS build
SHELL ["/bin/bash", "-o", "pipefail", "-c"]
WORKDIR /src
COPY protocol/src protocol/src
COPY server/src server/src
# The same compiler settings as the Makefile: Java 21, and the modules may use java.base only.
RUN set -eu; \
    mkdir -p /app/classes/protocol /app/classes/server; \
    find protocol/src -name '*.java' > /tmp/protocol.txt; \
    find server/src -name '*.java' > /tmp/server.txt; \
    javac --release 21 --limit-modules java.base -d /app/classes/protocol @/tmp/protocol.txt; \
    javac --release 21 --limit-modules java.base -cp /app/classes/protocol -d /app/classes/server @/tmp/server.txt
# java.base, and jdk.crypto.ec: on Java 21 the Ed25519 keys and X25519 key exchange live there
# (a runtime of java.base alone cannot make or read an Ed25519 key).
RUN jlink --add-modules java.base,jdk.crypto.ec \
          --strip-debug --no-man-pages --no-header-files --compress=zip-6 \
          --output /app/jre

# ---------------------------------------------------------------- libraries
# The runtime's shared libraries, as ldd resolves them on the runtime image's Debian release.
# The C library is in the runtime image. The C++ runtime libraries are copied from this
# release, so they match that C library, and only if the runtime needs them. Any other library
# fails the build here, not in the container. Temurin builds zlib into the JDK, so none is
# expected.
FROM ${DEBIAN_IMAGE} AS libraries
SHELL ["/bin/bash", "-o", "pipefail", "-c"]
COPY --from=build /app/jre /app/jre
RUN set -eu; \
    mkdir -p /out; \
    find /app/jre \( -name '*.so' -o -path '*/bin/java' \) -exec ldd {} + \
      | awk '$2 == "=>" {print $1, $3}' | sort -u > /tmp/needed; \
    while read -r name path; do \
      case "$name" in \
        libjava.so|libjvm.so|libjli.so|libnet.so|libnio.so|libverify.so|libzip.so|libjimage.so|libjsig.so) continue ;; \
      esac; \
      case "$path" in /app/jre/*) continue ;; esac; \
      case "$name" in \
        libc.so.*|libm.so.*|libdl.so.*|libpthread.so.*|librt.so.*) ;; \
        libgcc_s.so.*|libstdc++.so.*) \
          dir="/out/usr/lib/$(basename "$(dirname "$path")")"; mkdir -p "$dir"; cp -L "$path" "$dir/$name" ;; \
        *) echo "the runtime needs $name ($path), which the runtime image does not have" >&2; exit 1 ;; \
      esac; \
    done < /tmp/needed

# ---------------------------------------------------------------- runtime
FROM ${RUNTIME_IMAGE}
COPY --from=build /app /app
COPY --from=libraries /out/ /

# File names must be UTF-8, or the server refuses to start. The C library does not
# build C.UTF-8 in: it is a locale folder, which Debian ships in libc-bin and this base lacks.
COPY --from=libraries /usr/lib/locale/C.utf8 /usr/lib/locale/C.utf8
ENV LC_ALL=C.UTF-8

# The distroless "nonroot" user. Compose runs it as the owner of the mounted files instead
# (user: in compose.yaml); see the ADR.
USER 65532:65532

# /config  read-only: portus.conf, the server key, the health key, authorized_keys
# /state   the audit log and its anchors
# /data    the shares
# The passphrase arrives as a secret at /run/secrets/passphrase.
VOLUME ["/state", "/data"]
EXPOSE 3443

# -XX:-UsePerfData: the JVM would otherwise write a performance file under /tmp, and the
# container's root file system is meant to be read-only.
ENTRYPOINT ["/app/jre/bin/java", "-XX:-UsePerfData", "-XX:MaxRAMPercentage=75", \
            "-cp", "/app/classes/protocol:/app/classes/server", "portus.server.Server"]
CMD ["--config=/config/portus.conf"]

# Healthy means this server answered with its own key (ADR-0004, decision 8). Needs a
# health-key in portus.conf; each check is one line in the audit log.
HEALTHCHECK --interval=60s --timeout=10s --start-period=20s --retries=3 \
    CMD ["/app/jre/bin/java", "-XX:-UsePerfData", "-cp", "/app/classes/protocol:/app/classes/server", \
         "portus.server.Server", "--config=/config/portus.conf", "--health"]
