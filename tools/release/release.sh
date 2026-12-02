#!/usr/bin/env bash
# Builds a release from what `make` built: packages it twice and compares, then writes SHA256SUMS
# and an SBOM. Run by `make release LABEL=` (or LABEL=rc1 for a trial).
#
#   VERSION              1.0.0
#   LABEL                rc1, or empty for 1.0.0 itself                         (required)
#   SOURCE_DATE_EPOCH    the time stamped into every file; default: the date of the newest
#                        CHANGELOG.md heading, 00:00 UTC, so the same sources give the same time
#   SBOM                 no, to skip the SBOM (it needs Docker for syft)
#
# Writes build/release/<version>[-<label>]/: the packages, SHA256SUMS,
# sbom.spdx.json and repeat.txt (which files came out identical when built twice, and whether
# the app inside the .dmg did).
#
# Only Java 21 builds a release: the packages carry the runtime of the JDK that built them, and
# 21 is the version the code targets, the tests run on, and the one still getting fixes.
set -euo pipefail

cd "$(dirname "$0")/../.."
ROOT="$(pwd)"
VERSION="${VERSION:-1.0.0}"
[ "${LABEL+set}" = set ] || { echo "set LABEL (rc1, or LABEL= for the release itself)" >&2; exit 2; }
SUFFIX="${LABEL:+-$LABEL}"
REL="$ROOT/build/release/$VERSION$SUFFIX"

if [ -z "${SOURCE_DATE_EPOCH:-}" ]; then
    day="$(grep -m1 -E '^## ' CHANGELOG.md | grep -oE '[0-9]{4}-[0-9]{2}-[0-9]{2}' | head -1)"
    [ -n "$day" ] || { echo "no dated heading in CHANGELOG.md; set SOURCE_DATE_EPOCH" >&2; exit 2; }
    SOURCE_DATE_EPOCH="$(date -u -j -f %Y-%m-%d%H%M%S "${day}000000" +%s 2>/dev/null || date -u -d "$day" +%s)"
fi
export SOURCE_DATE_EPOCH VERSION LABEL
if command -v sha256sum >/dev/null; then SUM=(sha256sum); else SUM=(shasum -a 256); fi

JAVA_VERSION="$("${JAVA_HOME:+$JAVA_HOME/bin/}java" -version 2>&1 | grep -v '^Picked up' | head -1)"
if [ "$(echo "$JAVA_VERSION" | sed -E 's/.*version "([0-9]+).*/\1/')" != 21 ]; then
    echo "A release is built with Java 21; this is: $JAVA_VERSION" >&2
    echo "Install the latest JDK 21 (macOS: brew install --cask temurin@21), or point JAVA_HOME at one." >&2
    exit 1
fi

# Every file of the app folder (in a .app, the bundle) with its SHA-256, in a fixed order: the
# .dmg around it is never the same twice, so the app itself is compared this way.
app_manifest() {
    (cd "$ROOT/build/package/app" && find . \( -type f -o -type l \) -print | LC_ALL=C sort | while IFS= read -r f; do
        if [ -L "$f" ]; then echo "link $(readlink "$f")  $f"; else echo "$("${SUM[@]}" "$f" | cut -d' ' -f1)  $f"; fi
    done)
}

packages() { ls -1 "$ROOT/build/package" | grep -E '\.(dmg|tar\.gz)$'; }

echo "== building twice, stamped $(date -u -r "$SOURCE_DATE_EPOCH" 2>/dev/null || date -u -d "@$SOURCE_DATE_EPOCH")"
rm -rf "$REL" && mkdir -p "$REL"
bash tools/package/package.sh
mkdir -p "$REL/first"
packages | while IFS= read -r f; do cp "$ROOT/build/package/$f" "$REL/first/"; done
app_manifest > "$REL/first/app.manifest"
bash tools/package/package.sh
app_manifest > "$REL/app.manifest"

{
    echo "Built twice from the same sources with SOURCE_DATE_EPOCH=$SOURCE_DATE_EPOCH;"
    echo "$JAVA_VERSION, $(uname -s) $(uname -m)."
    echo
    packages | while IFS= read -r f; do
        a="$("${SUM[@]}" "$REL/first/$f" | cut -d' ' -f1)"
        b="$("${SUM[@]}" "$ROOT/build/package/$f" | cut -d' ' -f1)"
        if [ "$a" = "$b" ]; then echo "same       $f"; else echo "DIFFERENT  $f"; fi
    done
    if cmp -s "$REL/first/app.manifest" "$REL/app.manifest"; then
        echo "same       the app inside ($(wc -l < "$REL/app.manifest" | tr -d ' ') files)"
    else
        echo "DIFFERENT  the app inside; files that differ:"
        diff "$REL/first/app.manifest" "$REL/app.manifest" | grep '^>' | sed 's/^> [^ ]*  /             /' | head -40
    fi
} | tee "$REL/repeat.txt"
rm -rf "$REL/first"
packages | while IFS= read -r f; do cp "$ROOT/build/package/$f" "$REL/"; done
(cd "$REL" && packages | while IFS= read -r f; do "${SUM[@]}" "$f"; done > SHA256SUMS)
cat "$REL/SHA256SUMS"

if [ "${SBOM:-yes}" != no ]; then
    echo
    echo "== SBOM (syft): what the packages contain"
    command -v docker >/dev/null || { echo "Docker is needed for syft (or SBOM=no)" >&2; exit 1; }
    tools_dir="$(cd "$ROOT/build/package" && ls -d portus-tools-*/ | head -1)"
    docker run --rm -v "$ROOT/build/package:/in:ro" anchore/syft "dir:/in" \
        --exclude "./check" --exclude "./jars" --exclude "./icons" --exclude "./runtime-*" \
        --source-name "portus" --source-version "$VERSION$SUFFIX" -o spdx-json > "$REL/sbom.spdx.json"
    echo "sbom.spdx.json: $(grep -c '"SPDXID"' "$REL/sbom.spdx.json") elements, from build/package (the app and $tools_dir)"
fi

echo
echo "Release files: $REL"
grep -q DIFFERENT "$REL/repeat.txt" && echo "Something differs between the two builds: see repeat.txt (a .dmg always does)." || true
