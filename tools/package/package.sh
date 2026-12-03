#!/usr/bin/env bash
# Packages the project for this machine's system (macOS or Linux), from what `make` built.
# Run by `make package`. Writes into build/package/:
#
#   macOS: Portus-<version>[-<label>].dmg            the workbench app, with its own Java
#   Linux: Portus-<version>[-<label>]-linux-<arch>.tar.gz   the same, as an app folder
#   both:  portus-tools-<version>[-<label>]-<os>-<arch>.tar.gz
#          the command-line client, the server and keygen, with their own smaller Java
#
# Each Java runtime holds only the JDK modules its programs use (jdeps decides), and is checked
# by running PackageSmoke with it before anything is packaged: a missing module fails here.
# Unsigned: on macOS the first start needs System Settings > Privacy & Security > Open Anyway.
#
# Repeatable: with SOURCE_DATE_EPOCH set (tools/release/release.sh sets it), every jar entry and
# every file in the tarballs carries that time, in a fixed order, so building the same sources
# with the same JDK gives the same bytes. The .dmg is not repeatable (hdiutil writes its own
# dates); release.sh says which files matched.
set -euo pipefail

cd "$(dirname "$0")/../.."
ROOT="$(pwd)"
# macOS refuses an app version whose first number is 0, so builds before a release carry its version
# with a label in their file names (LABEL=preview); the release is built with LABEL= (empty).
VERSION="${VERSION:-1.0.1}"
LABEL="${LABEL-preview}"
SUFFIX="${LABEL:+-$LABEL}"
NAME="Portus"
BUILD="$ROOT/build"
OUT="$BUILD/package"
FLATLAF="$ROOT/lib/flatlaf-3.5.4.jar"

tool() {
    if [ -n "${JAVA_HOME:-}" ] && [ -x "$JAVA_HOME/bin/$1" ]; then echo "$JAVA_HOME/bin/$1"; return; fi
    command -v "$1" || { echo "$1 was not found: set JAVA_HOME to a JDK 21 or newer" >&2; exit 1; }
}
JAVA="$(tool java)"; JAVAC="$(tool javac)"; JAR="$(tool jar)"
JDEPS="$(tool jdeps)"; JLINK="$(tool jlink)"; JPACKAGE="$(tool jpackage)"

case "$(uname -s)" in
    Darwin) OS=macos ;;
    Linux) OS=linux; export LC_ALL="${LC_ALL:-C.UTF-8}" ;;   # the server needs UTF-8 file names
    *) echo "use tools/windows/package.ps1 on Windows" >&2; exit 1 ;;
esac
case "$(uname -m)" in
    arm64|aarch64) ARCH=aarch64 ;;
    x86_64|amd64) ARCH=x64 ;;
    *) ARCH="$(uname -m)" ;;
esac

for m in protocol server cli workbench; do
    [ -f "$BUILD/$m/.built" ] || { echo "build/$m is missing: run make first" >&2; exit 1; }
done
[ -f "$FLATLAF" ] || { echo "$FLATLAF is missing: run make first" >&2; exit 1; }

rm -rf "$OUT"
mkdir -p "$OUT/jars/workbench" "$OUT/jars/tools" "$OUT/icons" "$OUT/check"

# A tarball whose bytes depend only on the files' contents and modes: a fixed order, one time,
# no owners, no macOS metadata, and gzip without its own name and date. GNU tar or bsdtar (macOS).
pack() { # folder, entry, tarball
    if [ -n "${SOURCE_DATE_EPOCH:-}" ]; then
        stamp="$(date -u -r "$SOURCE_DATE_EPOCH" +%Y%m%d%H%M.%S 2>/dev/null || date -u -d "@$SOURCE_DATE_EPOCH" +%Y%m%d%H%M.%S)"
        find "$1/$2" -exec env TZ=UTC touch -h -t "$stamp" {} +
    fi
    (cd "$1" && find "$2" -print | LC_ALL=C sort) > "$OUT/pack.list"
    if tar --version 2>/dev/null | grep -q 'GNU tar'; then
        tar -C "$1" --no-recursion --owner=0 --group=0 --numeric-owner --format=gnu -cf - -T "$OUT/pack.list" | gzip -n -9 > "$3"
    else
        tar -C "$1" -n --uid 0 --gid 0 --uname "" --gname "" --no-mac-metadata --no-xattrs --no-acls --format=ustar \
            -cf - -T "$OUT/pack.list" | gzip -n -9 > "$3"
    fi
    rm "$OUT/pack.list"
}

echo "== jars"
DATE_ARGS=()
if [ -n "${SOURCE_DATE_EPOCH:-}" ]; then
    # jar wants ISO 8601; date differs between macOS (-r) and GNU (-d @).
    iso="$(date -u -r "$SOURCE_DATE_EPOCH" +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || date -u -d "@$SOURCE_DATE_EPOCH" +%Y-%m-%dT%H:%M:%SZ)"
    DATE_ARGS=(--date="$iso")
fi
for m in protocol server cli workbench; do
    # Entries in a fixed order (C collation), without make's .built marker. Relative names, so a
    # folder with a space in its name can't split a line of the list.
    (cd "$BUILD/$m" && find . -type f ! -name .built | sed 's|^\./||' | LC_ALL=C sort > "$OUT/jars/$m.files" \
        && "$JAR" --create "${DATE_ARGS[@]+"${DATE_ARGS[@]}"}" --file "$OUT/jars/$m.jar" @"$OUT/jars/$m.files")
    rm "$OUT/jars/$m.files"
done
cp "$OUT/jars/protocol.jar" "$OUT/jars/server.jar" "$OUT/jars/workbench.jar" "$FLATLAF" "$OUT/jars/workbench/"
# The licenses travel with the app (MIT for Portus; FlatLaf's Apache-2.0 requires its text).
cp "$ROOT/LICENSE" "$ROOT/THIRD-PARTY-NOTICES.txt" "$OUT/jars/workbench/"
cp "$OUT/jars/protocol.jar" "$OUT/jars/server.jar" "$OUT/jars/cli.jar" "$OUT/jars/tools/"

echo "== modules (jdeps)"
# jdk.crypto.ec holds the elliptic-curve code TLS and Ed25519 use on JDK 21. It is loaded as a
# provider, which jdeps can't see, so it is added by hand where the JDK still has it.
ec=""
if "$JAVA" --list-modules | grep -q '^jdk\.crypto\.ec@'; then ec=",jdk.crypto.ec"; fi
modules() { "$JDEPS" --ignore-missing-deps --multi-release 21 --print-module-deps "$@"; }
WORKBENCH_MODULES="$(modules "$OUT"/jars/workbench/*.jar)$ec"
TOOLS_MODULES="$(modules "$OUT"/jars/tools/*.jar)$ec"
echo "workbench: $WORKBENCH_MODULES"
echo "tools:     $TOOLS_MODULES"

echo "== runtimes (jlink)"
# Native commands are kept: keygen runs the runtime's own keytool.
for kind in workbench tools; do
    if [ "$kind" = workbench ]; then mods="$WORKBENCH_MODULES"; else mods="$TOOLS_MODULES"; fi
    "$JLINK" --add-modules "$mods" --strip-debug --no-man-pages --no-header-files --compress=zip-6 \
        --output "$OUT/runtime-$kind"
done

echo "== checking each runtime (PackageSmoke)"
"$JAVAC" --release 21 -d "$OUT/check" -cp "$BUILD/protocol:$BUILD/server:$BUILD/cli:$BUILD/workbench:$FLATLAF" \
    "$ROOT/test/portus/PackageSmoke.java" "$ROOT/test/portus/TestKeys.java" "$ROOT/test/portus/IconExport.java"
"$OUT/runtime-tools/bin/java" -cp "$OUT/check:$OUT/jars/tools/protocol.jar:$OUT/jars/tools/server.jar:$OUT/jars/tools/cli.jar" \
    portus.PackageSmoke tools
"$OUT/runtime-workbench/bin/java" -cp "$OUT/check:$(printf '%s:' "$OUT"/jars/workbench/*.jar)" \
    portus.PackageSmoke workbench

echo "== icons"
"$JAVA" -Djava.awt.headless=true -cp "$OUT/check:$BUILD/workbench:$BUILD/protocol:$BUILD/server:$FLATLAF" \
    portus.IconExport "$OUT/icons"

echo "== the workbench app (jpackage)"
icon_args=()
mac_args=()
if [ "$OS" = macos ]; then
    set_dir="$OUT/icons/AppIcon.iconset"
    mkdir -p "$set_dir"
    for s in 16 32 128 256 512; do
        cp "$OUT/icons/icon-$s.png" "$set_dir/icon_${s}x${s}.png"
        cp "$OUT/icons/icon-$((s * 2)).png" "$set_dir/icon_${s}x${s}@2x.png"
    done
    iconutil -c icns "$set_dir" -o "$OUT/icons/AppIcon.icns"
    icon_args=(--icon "$OUT/icons/AppIcon.icns")
    mac_args=(--mac-package-identifier portus.workbench --mac-package-name "$NAME")
else
    icon_args=(--icon "$OUT/icons/icon-256.png")
fi
"$JPACKAGE" --type app-image --name "$NAME" --app-version "$VERSION" \
    --input "$OUT/jars/workbench" --main-jar workbench.jar --main-class portus.workbench.WorkbenchApp \
    --runtime-image "$OUT/runtime-workbench" --dest "$OUT/app" "${icon_args[@]}" "${mac_args[@]}"
# The app makes keys (Settings, sharing and This Device's Key) with its runtime's own keytool.
if [ -z "$(find "$OUT/app" -path '*/bin/keytool' -type f | head -n 1)" ]; then
    echo "the app's runtime has no bin/keytool: the app could not make keys" >&2
    exit 1
fi

if [ "$OS" = macos ]; then
    # The disk image's own icon: jpackage would show Java's mascot unless given <name>-volume.icns.
    mkdir -p "$OUT/dmg-resources"
    cp "$OUT/icons/AppIcon.icns" "$OUT/dmg-resources/$NAME-volume.icns"
    "$JPACKAGE" --type dmg --app-image "$OUT/app/$NAME.app" --name "$NAME" --app-version "$VERSION" \
        --resource-dir "$OUT/dmg-resources" --dest "$OUT"
    if [ -n "$SUFFIX" ]; then mv "$OUT/$NAME-$VERSION.dmg" "$OUT/$NAME-$VERSION$SUFFIX.dmg"; fi
else
    pack "$OUT/app" "$NAME" "$OUT/$NAME-$VERSION$SUFFIX-linux-$ARCH.tar.gz"
fi

echo "== the command-line tools"
TOOLS="portus-tools-$VERSION$SUFFIX-$OS-$ARCH"
T="$OUT/$TOOLS"
mkdir -p "$T/bin" "$T/lib"
cp -R "$OUT/runtime-tools" "$T/runtime"
cp "$OUT"/jars/tools/*.jar "$T/lib/"
cp "$ROOT/LICENSE" "$T/"
launcher() { # name, classpath jars, main class
    cat > "$T/bin/$1" <<EOF
#!/bin/sh
# $1: runs $3 with the Java runtime in this folder.
here="\$(cd "\$(dirname "\$0")/.." && pwd)"
if [ "\$(uname -s)" != Darwin ] && [ -z "\${LC_ALL:-}" ]; then export LC_ALL=C.UTF-8; fi
exec "\$here/runtime/bin/java" -cp "$2" $3 "\$@"
EOF
    chmod 755 "$T/bin/$1"
}
launcher portus        '$here/lib/protocol.jar:$here/lib/cli.jar'    portus.cli.Cli
launcher portus-server '$here/lib/protocol.jar:$here/lib/server.jar' portus.server.Server
launcher portus-keygen '$here/lib/protocol.jar'                      portus.protocol.tls.Keygen
launcher portus-audit  '$here/lib/protocol.jar:$here/lib/server.jar' portus.server.AuditLog
cat > "$T/README.txt" <<EOF
Portus $VERSION$SUFFIX, command-line tools for $OS ($ARCH). No Java needs to be installed.

  bin/portus-keygen FILE [NAME]                  create a key (asks for a passphrase, prints its fingerprint)
  bin/portus-server --config=portus.conf         run the server; add --check-config or --health
  bin/portus --key=me.p12 HOST PORT [COMMAND]    the client: shares, ls, get, put, rm, mv, jobs, wait, quit
  bin/portus-audit verify audit.log [--anchors=anchors.txt]   check the server's audit log

docs/setup.md in the project explains the configuration file and how keys are exchanged.
EOF
pack "$OUT" "$TOOLS" "$OUT/$TOOLS.tar.gz"
"$T/bin/portus" >/dev/null 2>&1 && { echo "bin/portus ran with no arguments and did not complain" >&2; exit 1; } || true

echo
echo "Packages in build/package:"
ls -1 "$OUT" | grep -E '\.(dmg|tar\.gz)$' | sed 's/^/  /'
