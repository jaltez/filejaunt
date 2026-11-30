#!/usr/bin/env bash
# Build the web library + reference app, then publish the library to the local
# filejaunt.com checkout (served verbatim) plus sha256 sidecars.
#
# The site owns its own UI (app/index.html + app/app.js); only the built
# library (app/fj.js) is overwritten here. The reference example stays in the
# core repo as web/dist/filejaunt.html.
#
# Publishes only from a clean tree: build.mjs stamps every artifact with the
# commit hash, which is only a true statement when the tree equals the commit.
set -euo pipefail
cd "$(dirname "$0")/.."

if ! git diff --quiet || ! git diff --cached --quiet; then
  echo "error: working tree has uncommitted changes; commit or stash them first" \
       "(artifacts are stamped with the commit hash, which must describe them)" >&2
  git status --short >&2
  exit 1
fi
COMMIT=$(git rev-parse HEAD)

# One wasm-pack version: the wasm is part of the reproducible artifact.
WASM_PACK_VERSION=0.15.1
installed=$(wasm-pack --version 2>/dev/null | awk '{print $2}' || true)
if [ "$installed" != "$WASM_PACK_VERSION" ]; then
  echo "error: wasm-pack $WASM_PACK_VERSION required (found: ${installed:-none}) —" \
       "cargo install wasm-pack --version $WASM_PACK_VERSION --locked" >&2
  exit 1
fi

echo "==> building wasm"
wasm-pack build crates/fj-wasm --target web --out-dir pkg --out-name filejaunt_wasm -- --locked

echo "==> building web library + example"
(cd web && node build.mjs)

DIST=web/dist
for f in fj.js filejaunt.html; do
  test -s "$DIST/$f" || { echo "error: $DIST/$f missing" >&2; exit 1; }
done
(cd "$DIST" && sha256sum -c fj.js.sha256 filejaunt.html.sha256)

echo "==> $(head -n1 "$DIST/fj.js" | sed 's|^// ||')"
echo "==> commit $COMMIT"
echo "==> sha256"
(cd "$DIST" && sha256sum fj.js filejaunt.html)

DEST=../filejaunt.com/app
if mkdir -p "$DEST" 2>/dev/null; then
  cp "$DIST/fj.js" "$DEST/fj.js"
  # the site ships the library only; filejaunt.html stays a core-repo example
  cp "$DIST/fj.js.sha256" "$DEST/"
  (cd "$DEST" && sha256sum fj.js > sha256.txt)
  echo "==> published to $DEST"
else
  echo "warning: cannot write $DEST (permissions); library stays in $DIST/" >&2
fi
