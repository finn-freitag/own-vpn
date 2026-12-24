{
  description = "Own VPN: desktop app to switch between your VPN connections";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

  outputs = { nixpkgs, ... }:
    let
      forAllSystems = f: nixpkgs.lib.genAttrs [ "x86_64-linux" "aarch64-linux" ] (system: f nixpkgs.legacyPackages.${system});
    in
    {
      packages = forAllSystems (pkgs: {
        default = pkgs.callPackage ./desktop/package.nix { };
      });

      devShells = forAllSystems (pkgs: {
        default = pkgs.mkShell {
          packages = with pkgs; [ nodejs_24 electron go shellcheck actionlint ];
          # The Electron from npm does not run on NixOS.
          ELECTRON_OVERRIDE_DIST_PATH = "${pkgs.electron}/bin";
        };
      });
    };
}
