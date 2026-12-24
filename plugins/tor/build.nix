# Builds a Tor that runs on every Linux system: one static file that needs no other libraries.
#   nix-build plugins/tor/build.nix -A x64
let
  inherit ((builtins.fromJSON (builtins.readFile ../../flake.lock)).nodes.nixpkgs) locked;
  pkgs = import (fetchTarball {
    url = "https://github.com/NixOS/nixpkgs/archive/${locked.rev}.tar.gz";
    sha256 = locked.narHash;
  }) { system = "x86_64-linux"; };

  package =
    {
      stdenv,
      pkg-config,
      libevent,
      openssl,
      zlib,
    }:
    stdenv.mkDerivation {
      pname = "tor-static";
      inherit (pkgs.tor) version src;

      nativeBuildInputs = [ pkg-config ];
      buildInputs = [
        (libevent.override { sslSupport = false; })
        openssl
        zlib
      ];
      configureFlags = map (part: "--disable-${part}") [
        "asciidoc"
        "manpage"
        "html-manual"
        "lzma"
        "zstd"
        "seccomp"
        "systemd"
        "module-relay"
        "module-dirauth"
        "unittests"
        "tool-name-check"
      ];
      enableParallelBuilding = true;
      installPhase = ''
        install -D src/app/tor $out/bin/tor
        {
          printf '==== Tor ====\n\n'
          cat LICENSE
          printf '\n==== OpenSSL ====\n\n'
          tar -xOf ${openssl.src} --wildcards --no-wildcards-match-slash '*/LICENSE.txt'
          printf '\n==== libevent ====\n\n'
          tar -xOf ${libevent.src} --wildcards --no-wildcards-match-slash '*/LICENSE'
          printf '\n==== zlib ====\n\n'
          tar -xOf ${zlib.src} --wildcards --no-wildcards-match-slash '*/LICENSE'
        } >$out/licenses.txt
      '';
    };
in
{
  x64 = pkgs.pkgsStatic.callPackage package { };
  arm64 = pkgs.pkgsCross.aarch64-multiplatform-musl.pkgsStatic.callPackage package { };
}
