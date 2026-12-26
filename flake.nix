{
  description = "Denet – a streaming process monitoring tool";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixpkgs-unstable";
    flake-utils.url = "github:numtide/flake-utils";
    naersk.url = "github:nmattia/naersk";
    # naersk builds with its own nixpkgs unless told otherwise, and that one
    # lags behind: its rustc was too old for ratatui (needs 1.88)
    naersk.inputs.nixpkgs.follows = "nixpkgs";
  };

  outputs = { self, nixpkgs, flake-utils, naersk, ... }:
    flake-utils.lib.eachDefaultSystem (system:
      let
        pkgs = nixpkgs.legacyPackages.${system};
        naersk-lib = naersk.lib.${system};
      in {
        packages = {
          denet = naersk-lib.buildPackage {
            pname = "denet";
            version = "0.12.0"; # x-release-please-version
            src = ./.;

            # naersk takes cargo flags through cargoBuildOptions (it ignores
            # cargoExtraArgs). macOS gets `gpu`: the Apple backend only links
            # system frameworks. Left off on Linux, where NVML would need the
            # driver's library path. For eBPF add "--features" "ebpf".
            cargoBuildOptions = opts: opts ++ [ "--no-default-features" ]
              ++ pkgs.lib.optionals pkgs.stdenv.hostPlatform.isDarwin [ "--features" "gpu" ];

            # Set CARGO_FEATURE_EBPF to ensure build.rs detects the feature
            # CARGO_FEATURE_EBPF = "1";

            cargoBuildFlags = [
              "--release"
            ];

            # Use Python directly - simpler approach
            PYTHON_SYS_EXECUTABLE = "${pkgs.python312}/bin/python";
            PYO3_PYTHON = "${pkgs.python312}/bin/python";

            # Required build dependencies
            nativeBuildInputs = with pkgs; [
              clang
              llvm
              pkg-config
              python312
              #linuxHeaders  # Linux headers for eBPF development
              #libbpf
            ];

            # Add compile flags for BPF headers
            NIX_CFLAGS_COMPILE = pkgs.lib.optionalString pkgs.stdenv.hostPlatform.isLinux "-I${pkgs.linuxHeaders}/include -I${pkgs.libbpf}/include";

            # Set Cargo build target
            CARGO_BUILD_TARGET = pkgs.stdenv.hostPlatform.rust.rustcTargetSpec;

            meta = with pkgs.lib; {
              description = "Streaming process monitoring tool";
              homepage = "https://github.com/btraven00/denet";
              license = licenses.gpl3Plus;
              maintainers = [ ]; # Optional: add yourself
              platforms = platforms.linux ++ platforms.darwin;
            };
          };

          default = self.packages.${system}.denet;
        };

        devShell = pkgs.mkShell {
          buildInputs = with pkgs; [
            rustc
            cargo
            #clang
            #llvm
            pkg-config
            python312
            #linuxHeaders
            #libbpf
          ];
        };
      });
}
