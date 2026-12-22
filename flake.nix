# GoVault on Nix (Linux). Usage and packaging notes are kept in comments here
# and in nix/package.nix.
#
# Install in a NixOS configuration:
#
#   inputs.govault.url = "github:txchen/govault"; # or github:USER/govault/BRANCH
#   # Optional: reuse your nixpkgs (it must provide Go 1.27; when nixpkgs still
#   # ships Go 1.27.4 the package builds 1.27.5 from source).
#   inputs.govault.inputs.nixpkgs.follows = "nixpkgs";
#   # In nixpkgs.lib.nixosSystem:
#   #   specialArgs = { inherit inputs; };
#   # and in a module:
#   #   environment.systemPackages = [
#   #     inputs.govault.packages.${pkgs.stdenv.hostPlatform.system}.default
#   #   ];
#
# Home Manager works the same way with `extraSpecialArgs = { inherit inputs; };`
# and `home.packages = [ inputs.govault.packages.${pkgs.stdenv.hostPlatform.system}.default ];`.
# The package installs GoVault's desktop entry, icon, AppStream metadata and the
# `gv` CLI. With the flake enabled on the command line:
#
#   nix build .#                         # build the package into ./result
#   nix run github:txchen/govault -- --demo
#   nix run github:txchen/govault#gv -- --version
#   nix develop github:txchen/govault
#
# Development commands inside `nix develop` (from the repository root):
#
#   go build ./cmd/govault               # build the desktop app (./govault)
#   go build ./cmd/gv                    # build the gv CLI (./gv)
#   go run ./cmd/govault                 # run the desktop app (normal mode)
#   go run ./cmd/govault --demo          # run the desktop app with the demo vault
#   go run ./cmd/gv --help               # run the gv CLI
#   go run ./cmd/gv --version
#
# The shell includes the package's GTK/WebKit runtime environment so these
# go run commands work directly.
#
# The desktop demo uses a built-in sample vault and separate settings; normal
# mode uses your regular GoVault profile and server configuration.
#
# `flake.lock` pins nixpkgs. Update it with `nix flake update` here, or with
# `nix flake update govault` in a configuration that consumes this flake.
# There is no published binary cache for this flake: the first build compiles
# Go 1.27.5 (when the pinned nixpkgs still ships an older Go) and GoVault
# locally.
#
# GoVault keeps credentials in the freedesktop.org Secret Service
# (org.freedesktop.secrets). A minimal session such as labwc does not start a
# provider by itself; on NixOS enable GNOME Keyring in the system configuration
# and log in through the display manager so PAM starts and unlocks it:
#
#   services.gnome.gnome-keyring.enable = true;
#
# KWallet is an alternative Secret Service provider. Without one, sign-in
# fails with "the platform has no secure store for secrets".
{
  description = "GoVault — native desktop client for Vaultwarden and Bitwarden, with the gv CLI";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

  outputs =
    { self, nixpkgs }:
    let
      systems = [
        "x86_64-linux"
        "aarch64-linux"
      ];

      forAllSystems =
        f:
        nixpkgs.lib.genAttrs systems (
          system:
          f {
            inherit system;
            pkgs = import nixpkgs {
              inherit system;
              # GoVault's license (MIT + NO CLAUDE License) marks the package as
              # unfree. Allow only this package, not unfree packages globally.
              config.allowUnfreePredicate = pkg: nixpkgs.lib.getName pkg == "govault";
            };
          }
        );
    in
    {
      packages = forAllSystems (
        { pkgs, ... }:
        let
          govault = pkgs.callPackage ./nix/package.nix { };
        in
        {
          inherit govault;
          default = govault;
        }
      );

      # `nix run` defaults to `apps.<system>.default` (GoVault); `#gv` runs
      # the command-line client built into the same package.
      apps = forAllSystems (
        { system, ... }:
        let
          govault = self.packages.${system}.govault;
          app = program: description: {
            type = "app";
            inherit program;
            meta = { inherit description; };
          };
        in
        {
          default = app "${govault}/bin/govault" "Run the GoVault desktop client";
          govault = app "${govault}/bin/govault" "Run the GoVault desktop client";
          gv = app "${govault}/bin/gv" "Run the gv command-line client";
        }
      );

      checks = forAllSystems (
        { system, ... }: {
          default = self.packages.${system}.govault;
          govault = self.packages.${system}.govault;
        }
      );

      formatter = forAllSystems ({ pkgs, ... }: pkgs.nixfmt);

      # The effective Go toolchain is the package's toolchain, so development
      # and packaging use the same Go 1.27.5 override. NSGo is invoked through
      # the go.mod tool directive (`go tool nsgo`); CGO is disabled for builds.
      devShells = forAllSystems (
        { system, pkgs }:
        let
          govault = self.packages.${system}.govault;
        in
        {
          default = pkgs.mkShell {
            # Include the package's runtime libraries and setup hooks, then
            # export the same library search path and schemas its wrapper uses
            # so `go run ./cmd/govault` can load GTK/WebKit at runtime.
            packages = [
              govault.go
              pkgs.gopls
              pkgs.gotools
              pkgs.git
            ]
            ++ govault.runtimeLibs;

            shellHook = ''
              export CGO_ENABLED=0
              export LD_LIBRARY_PATH="${pkgs.lib.makeLibraryPath govault.runtimeLibs}''${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
              export XDG_DATA_DIRS="''${GSETTINGS_SCHEMAS_PATH:+$GSETTINGS_SCHEMAS_PATH:}''${XDG_DATA_DIRS:-/usr/local/share:/usr/share}"
            '';
          };
        }
      );
    };
}
