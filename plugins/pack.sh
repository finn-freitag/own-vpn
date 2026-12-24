#!/bin/sh
# Packs every plugin into release/, ready to be installed in the app. Needs Go, and Nix for Tor.
# Programs get the names helper-ARCHITECTURE and tor-ARCHITECTURE, with the architectures of Node.js.
set -eu
cd "$(dirname "$0")"

rm -rf release
mkdir release

for source in */src; do
	id=${source%/src}
	export CGO_ENABLED=0 GOOS=linux
	GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o "$id/helper-x64" "./$source"
	GOARCH=arm64 go build -trimpath -ldflags="-s -w" -o "$id/helper-arm64" "./$source"
	# The licenses of the libraries have to be part of the package.
	go list -deps -f '{{with .Module}}{{if not .Main}}{{.Path}} {{.Dir}}{{end}}{{end}}' "./$source" | sort -u |
		while read -r module folder; do
			printf '==== %s ====\n\n' "$module"
			cat "$folder"/LICENSE*
			echo
		done >"$id/licenses.txt"
done

for arch in x64 arm64; do
	tor=$(nix-build --no-out-link tor/build.nix -A "$arch")
	install -m 755 "$tor/bin/tor" "tor/tor-$arch"
done
cat "$tor/licenses.txt" >>tor/licenses.txt

for manifest in */plugin.json; do
	id=${manifest%/plugin.json}
	version=$(sed -n 's/.*"version": "\([^"]*\)".*/\1/p' "$manifest")
	tar -czf "release/own-vpn-plugin-$id-$version.tar.gz" --exclude=src --exclude='*.nix' "$id"
done
