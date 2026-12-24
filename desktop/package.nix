{
  lib,
  buildNpmPackage,
  importNpmLock,
  copyDesktopItems,
  makeDesktopItem,
  makeWrapper,
  electron,
  esbuild,
}:

let
  package = lib.importJSON ./package.json;
  lock = lib.importJSON ./package-lock.json;
  isRuntime = entry: !(entry.dev or false);
in
buildNpmPackage {
  pname = package.name;
  inherit (package) version;

  src = lib.fileset.toSource {
    root = ./.;
    fileset = lib.fileset.unions [
      ./assets
      ./build.sh
      ./package-lock.json
      ./package.json
      ./src
      ./test
    ];
  };

  # Only the runtime dependencies, the build tools come from nixpkgs.
  npmDeps = importNpmLock {
    package = removeAttrs package [ "devDependencies" ];
    packageLock = lock // {
      packages = lib.filterAttrs (_: isRuntime) lock.packages // {
        "" = removeAttrs lock.packages."" [ "devDependencies" ];
      };
    };
  };
  npmConfigHook = importNpmLock.npmConfigHook;

  nativeBuildInputs = [
    copyDesktopItems
    esbuild
    makeWrapper
  ];

  postPatch = "patchShebangs build.sh";

  doCheck = true;
  checkPhase = ''
    runHook preCheck
    npm test
    runHook postCheck
  '';

  installPhase = ''
    runHook preInstall
    mkdir -p $out/share/own-vpn
    cp -r dist package.json $out/share/own-vpn
    install -Dm644 assets/icon.png $out/share/icons/hicolor/512x512/apps/own-vpn.png
    makeWrapper ${lib.getExe electron} $out/bin/own-vpn --add-flags $out/share/own-vpn
    runHook postInstall
  '';

  desktopItems = [
    (makeDesktopItem {
      name = "own-vpn";
      desktopName = "Own VPN";
      comment = package.description;
      exec = "own-vpn";
      icon = "own-vpn";
      categories = [ "Network" ];
    })
  ];

  meta = {
    inherit (package) description homepage;
    license = lib.licenses.mit;
    mainProgram = "own-vpn";
    platforms = lib.platforms.linux;
  };
}
