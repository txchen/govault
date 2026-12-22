# Nix package for GoVault's desktop app and its gv CLI.
#
# GoVault is released with `go tool nsgo build`, but NSGo's packaging pipeline
# expects its own platform downloads and cannot run in the Nix sandbox. This
# derivation builds the two Go binaries directly with buildGoModule and
# recreates the parts of an NSGo Linux package that Nix needs: version and
# application identity, third-party license notices, desktop entry, icons,
# AppStream metadata, and a runtime wrapper for the GTK/WebKit libraries that
# NSGo's zero-CGO desktop backend loads at runtime.
{
  lib,
  stdenv,
  fetchurl,
  buildPackages,
  buildGo127Module,
  coreutils,
  gnused,
  wrapGAppsHook4,
  makeWrapper,
  imagemagick,
  glib,
  gtk4,
  pango,
  cairo,
  libsoup_3,
  webkitgtk_6_0,
  gst_all_1,
}:

let
  inherit (lib) versionOlder;

  # cmd/govault/nsgo.yaml is the release's single source of truth for version;
  # do not duplicate the version in the flake.
  version =
    let
      lines = lib.splitString "\n" (builtins.readFile ../cmd/govault/nsgo.yaml);
      line = lib.findFirst (
        l: lib.hasPrefix "version:" l
      ) (throw "version: not found in cmd/govault/nsgo.yaml") lines;
    in
    lib.trim (lib.removePrefix "version:" line);

  # go.mod requires Go 1.27.5 (which includes security fixes). Nixpkgs has
  # lagged behind at 1.27.4, so build Go 1.27.5 from the official tarball while
  # the chosen nixpkgs is older, and stop overriding once nixpkgs catches up.
  # Pattern adapted from nixpkgs PR #604385.
  needGo1275 = versionOlder buildPackages.go_1_27.version "1.27.5";

  go127 =
    if needGo1275 then
      buildPackages.go_1_27.overrideAttrs {
        version = "1.27.5";
        src = fetchurl {
          url = "https://go.dev/dl/go1.27.5.src.tar.gz";
          hash = "sha256-cri6xmlmaxpycG8HA7q/iTbzFhg6/UzcR5rbKlmzR3k=";
        };
      }
    else
      buildPackages.go_1_27;

  buildGoModule = if needGo1275 then buildGo127Module.override { go = go127; } else buildGo127Module;

  # NSGo target names (from cmd/govault/nsgo.yaml build.targets) used by
  # `nsgo licenses -target`.
  nsgoTarget =
    {
      x86_64-linux = "linux_x64";
      aarch64-linux = "linux_arm64";
    }
    .${stdenv.hostPlatform.system}
      or (throw "GoVault's flake does not support ${stdenv.hostPlatform.system}");

  # Runtime libraries loaded through purego by the zero-CGO desktop backend.
  # NSGo documents GTK 4.14+, Pango, Cairo, libsoup 3, WebKitGTK 6.0 for web
  # views, and GStreamer plugins for audio/video. gv is headless and does not
  # use any of these.
  runtimeLibs = [
    # NSGo dlopens GLib, GObject and GIO by soname directly. lib.makeLibraryPath
    # only includes the listed packages' lib directories, so glib must be listed
    # even though GTK/Pango already depend on it transitively.
    glib
    gtk4
    pango
    cairo
    libsoup_3
    webkitgtk_6_0
    gst_all_1.gstreamer
    gst_all_1.gst-plugins-base
    gst_all_1.gst-plugins-good
    gst_all_1.gst-plugins-bad
    gst_all_1.gst-libav
  ];
in
buildGoModule {
  pname = "govault";
  inherit version;

  # Keep the source explicit so documentation or flake edits do not trigger a
  # rebuild or invalidate the module vendor hash.
  src = lib.fileset.toSource {
    root = ../.;
    fileset = lib.fileset.unions [
      ../go.mod
      ../go.sum
      ../LICENSE
      ../cmd
      ../internal
      ../scripts
    ];
  };

  # The installer test hardcodes /usr/bin:/bin for the script's PATH. In the
  # Nix sandbox sed and rm live in the store, so prepend them while keeping
  # /usr/bin:/bin as a fallback.
  postPatch = ''
    substituteInPlace cmd/govault/installer_gv_test.go \
      --replace-fail ':/usr/bin:/bin' ':${
        lib.makeBinPath [
          coreutils
          gnused
        ]
      }:/usr/bin:/bin'
  '';

  # proxyVendor makes the module cache available through a file:// proxy so
  # `go tool nsgo` (a go.mod tool directive) can run offline in the sandbox.
  proxyVendor = true;
  # Filled from Nix's fixed-output hash mismatch on the first build.
  vendorHash = "sha256-8zSAlYeFlGE6uJ+xTgB2hh1ob5WmlSV/CByCCHv2VQ8=";

  # Both binaries ship in one package, matching NSGo's Linux packages which
  # place gv beside the app and link it into /usr/bin.
  subPackages = [
    "cmd/govault"
    "cmd/gv"
  ];

  env.CGO_ENABLED = 0;
  doCheck = true;

  # buildGoModule passes tags and ldflags to `go test` too. NSGo's release
  # tags make nsgotest fail to compile; upstream CI runs the tests without
  # them. Keep release flags for installed binaries and run the tests without
  # those tags and flags, as upstream CI does.
  #
  # The tested rows themselves exist on every platform, but SettingsView only
  # renders the biometric and other platform-specific rows on Windows/macOS.
  # On Linux the page fits inside the 1100x900 test viewport, so ScrollIntoView
  # cannot scroll; skip only that platform-specific test.
  checkPhase = ''
    runHook preCheck
    export GOFLAGS="''${GOFLAGS//-trimpath/}"
    go test -count=1 -skip '^TestSettingsTogglesPreserveScroll$' ./...
    runHook postCheck
  '';

  # Release tags: nsgo_release selects production behavior; nsgo_noupdates
  # compiles out the built-in updater because Nix manages updates.
  tags = [
    "nsgo_release"
    "nsgo_noupdates"
  ];

  # GoVault's desktop binary has no main.version flag; NSGo reads its
  # application identity from core.* variables stamped at link time. gv also
  # reads main.version. appRelease=1 marks this as a release build, while
  # updateChannel=none tells NSGo this build is distributed outside its own
  # updater alongside the nsgo_noupdates tag.
  ldflags = [
    "-s"
    "-w"
    "-X main.version=${version}"
    "-X github.com/nsgo-dev/nsgo/core.appName=GoVault"
    "-X github.com/nsgo-dev/nsgo/core.appID=dev.txchen.govault"
    "-X github.com/nsgo-dev/nsgo/core.appVersion=${version}"
    "-X github.com/nsgo-dev/nsgo/core.appBuild=${version}"
    "-X github.com/nsgo-dev/nsgo/core.appRelease=1"
    "-X github.com/nsgo-dev/nsgo/internal/backend.updateChannel=none"
  ];

  nativeBuildInputs = [
    imagemagick
    makeWrapper
    wrapGAppsHook4
  ];

  buildInputs = runtimeLibs;

  # Wrap only govault (see postFixup); gv must remain a plain headless binary.
  dontWrapGApps = true;

  # NSGo documents `nsgo licenses -overlay DIR` for plain `go build` packaging
  # such as Nix. Generate both the notices file installed in share/doc and the
  # overlay that links core.ThirdPartyNotices() into the binary. This belongs
  # in postConfigure (not preBuild, which is inherited by the vendor FOD).
  postConfigure = ''
    go mod download
    mkdir -p nsgo-licenses
    go tool nsgo licenses \
      -target ${nsgoTarget} \
      -overlay "$PWD/nsgo-licenses" \
      -o "$PWD/THIRD_PARTY_NOTICES.txt" \
      ./cmd/govault
    export GOFLAGS="$GOFLAGS -overlay=$PWD/nsgo-licenses/overlay.json"
  '';

  postInstall = ''
    install -Dm644 THIRD_PARTY_NOTICES.txt "$out/share/doc/govault/THIRD_PARTY_NOTICES.txt"

    # Mirror the desktop entry NSGo generates for Linux packages
    # (usr/share/applications/dev.txchen.govault.desktop). nsgo.yaml declares
    # no MIME types or URL schemes, so no MimeType line is emitted. The Exec
    # path must point at this package's binary, so write it here with $out.
    install -d "$out/share/applications"
    cat > "$out/share/applications/dev.txchen.govault.desktop" <<EOF
    [Desktop Entry]
    Type=Application
    Name=GoVault
    Exec=$out/bin/govault
    Icon=dev.txchen.govault
    Terminal=false
    StartupWMClass=dev.txchen.govault
    Categories=Utility;
    EOF

    # NSGo installs 256px and 512px hicolor icons scaled from the 1024px source.
    # Strip metadata so the resized PNGs do not retain the source's dimensions.
    for size in 256 512; do
      install -d "$out/share/icons/hicolor/''${size}x''${size}/apps"
      magick cmd/govault/assets/Icon.png -resize "''${size}x''${size}" -strip \
        "$out/share/icons/hicolor/''${size}x''${size}/apps/dev.txchen.govault.png"
    done

    # NSGo installs linux.share under /usr/share; GoVault's directory holds
    # only the AppStream metainfo. The desktop entry above and NSGo's own
    # packages deliberately do not store a desktop entry in linux/share.
    cp -r cmd/govault/linux/share/. "$out/share/"
  '';

  # Wrap only the GUI binary so it can find GTK/WebKit/GStreamer libraries and
  # GSettings schemas at runtime. gv stays unwrapped.
  postFixup = ''
    wrapProgram "$out/bin/govault" "''${gappsWrapperArgs[@]}" \
      --prefix LD_LIBRARY_PATH : "${lib.makeLibraryPath runtimeLibs}"
  '';

  # Expose the runtime library list to the flake devShell so `go run` gets the
  # same GTK/WebKit environment as the wrapped binary.
  passthru = {
    inherit runtimeLibs;
  };

  meta = {
    description = "Native desktop client for Vaultwarden and Bitwarden";
    homepage = "https://github.com/txchen/govault";
    # The license is MIT plus the NO CLAUDE License (MITNC-1.0), which excludes
    # Anthropic, its affiliates, and automated systems acting for them.
    # Independent third-party tool use is allowed. Nix marks the package unfree;
    # flake.nix allows only this package through allowUnfreePredicate.
    license = {
      spdxId = "LicenseRef-MITNC-1.0";
      shortName = "MITNC-1.0";
      fullName = "MIT + NO CLAUDE License";
      url = "https://github.com/txchen/govault/blob/master/LICENSE";
      free = false;
    };
    mainProgram = "govault";
    platforms = [
      "x86_64-linux"
      "aarch64-linux"
    ];
  };
}
