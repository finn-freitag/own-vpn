#!/bin/sh
# Bundles the app into dist/. Expects esbuild in the PATH, "npm run build" takes care of that.
set -eu
cd "$(dirname "$0")"

rm -rf dist
mkdir dist
esbuild src/main.ts src/preload.ts src/https.ts --bundle --platform=node --format=cjs --target=node24 \
	--external:electron --out-extension:.js=.cjs --outdir=dist --log-level=warning
esbuild src/ui/ui.ts --bundle --format=iife --target=chrome140 --outdir=dist --log-level=warning
cp src/ui/index.html src/ui/style.css assets/icon.png assets/tray-on.png assets/tray-off.png dist/
