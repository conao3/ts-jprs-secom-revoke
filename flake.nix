{
  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixpkgs-unstable";
    flake-parts.url = "github:hercules-ci/flake-parts";
    treefmt-nix.url = "github:numtide/treefmt-nix";
  };
  outputs =
    inputs:
    inputs.flake-parts.lib.mkFlake { inherit inputs; } {
      systems = [
        "x86_64-linux"
        "aarch64-darwin"
      ];
      imports = [ inputs.treefmt-nix.flakeModule ];
      perSystem =
        { pkgs, lib, ... }:
        let
          nodejs = pkgs.nodejs_24;
          pnpm = pkgs.pnpm.override { nodejs-slim = pkgs.nodejs-slim_24; };
          manifest = lib.importJSON ./package.json;
          pname = manifest.name;
          inherit (manifest) version;
          src = lib.cleanSource ./.;

          # The same archive and SHA-256 as scripts/build-tls-index.ts.
          tlsZip = pkgs.fetchurl {
            name = "TLS.zip";
            url = "https://bugzilla.mozilla.org/attachment.cgi?id=9697840";
            sha256 = "c378d63e6299840e8baa2a1d44324a8ce57137f201e7f2566a8131b2ba98f84a";
          };

          pnpmDeps = pkgs.fetchPnpmDeps {
            inherit
              pname
              version
              src
              pnpm
              ;
            fetcherVersion = 5;
            hash = "sha256-wpZ76OxNSqFCGPL7+j/EpaxXe83B+Qzqvj8KRhKgpAQ=";
          };

          tsrsBinary = lib.optionalString pkgs.stdenv.hostPlatform.isLinux ''
            export TSRS_BINARY="$PWD/node_modules/.pnpm/node_modules/@tsrs/linux-x64-musl/tsrs"
          '';

          mkProject =
            attrs:
            pkgs.stdenv.mkDerivation (
              {
                inherit version src pnpmDeps;
                nativeBuildInputs = [
                  nodejs
                  pnpm
                  pkgs.pnpmConfigHook
                  pkgs.unzip
                ];
                preBuild = ''
                  node scripts/build-tls-index.ts ${tlsZip}
                '';
              }
              // attrs
            );

          package = mkProject {
            inherit pname;
            nativeBuildInputs = [
              nodejs
              pnpm
              pkgs.pnpmConfigHook
              pkgs.unzip
              pkgs.makeWrapper
            ];
            buildPhase = ''
              runHook preBuild
              pnpm run build
              runHook postBuild
            '';
            # Node does not strip types under node_modules, so the sources live outside it.
            installPhase = ''
              runHook preInstall
              root="$out/lib/${pname}"
              mkdir -p "$root/public/data" "$root/node_modules" "$out/share"
              cp package.json "$root/"
              cp -r src "$root/src"
              cp -r public/data/tls "$root/public/data/tls"
              cp -rL node_modules/zod "$root/node_modules/zod"
              cp -r dist "$out/share/${pname}"
              makeWrapper ${lib.getExe nodejs} "$out/bin/${pname}" --add-flags "$root/src/cli.ts"
              runHook postInstall
            '';
            meta = {
              description = "Checker for the December 2026 SECOM, JPRS, and NII UPKI certificate revocations";
              homepage = "https://jprs-secom-revoke.conao3.com";
              license = lib.licenses.asl20;
              mainProgram = pname;
            };
          };

          # Runs the project-local vite-plus from any directory of the checkout.
          vp = pkgs.writeShellScriptBin "vp" ''
            exec "$(git rev-parse --show-toplevel)/node_modules/.bin/vp" "$@"
          '';
        in
        {
          treefmt.programs.nixfmt.enable = true;
          packages.default = package;
          checks = {
            inherit package;
            vp = mkProject {
              pname = "${pname}-check";
              buildPhase = ''
                runHook preBuild
                ${tsrsBinary}
                pnpm exec vp check
                pnpm exec vp test
                runHook postBuild
              '';
              installPhase = "touch $out";
            };
          };
          devShells.default = pkgs.mkShell {
            packages = [
              nodejs
              pnpm
              vp
              pkgs.unzip
              pkgs.jdk21_headless
            ];
            shellHook = lib.optionalString pkgs.stdenv.hostPlatform.isLinux ''
              export TSRS_BINARY="$(git rev-parse --show-toplevel)/node_modules/.pnpm/node_modules/@tsrs/linux-x64-musl/tsrs"
            '';
          };
        };
    };
}
