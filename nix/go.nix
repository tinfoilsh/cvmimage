{ pkgs, gpuSupport }:

let
  commonEnv.GOTOOLCHAIN = "local";

  nixRuntimePatchSuffixes = [
    "iana-etc-1.25.patch"
    "mailcap-1.17.patch"
    "tzdata-1.19.patch"
  ];
  # Pin the Go toolchain explicitly; bump this together with the src hash
  # whenever the toolchain needs an update.
  upstreamGo = pkgs.go_1_27.overrideAttrs (old: {
    version = "1.27.5";
    src = pkgs.fetchurl {
      url = "https://go.dev/dl/go1.27.5.src.tar.gz";
      hash = "sha256-cri6xmlmaxpycG8HA7q/iTbzFhg6/UzcR5rbKlmzR3k=";
    };
    patches = builtins.filter (
      patch:
      !pkgs.lib.any (
        suffix: pkgs.lib.hasSuffix suffix (builtins.baseNameOf (toString patch))
      ) nixRuntimePatchSuffixes
    ) old.patches;
  });
  buildGoModule = pkgs.buildGoModule.override { go = upstreamGo; };
  cgoEnv = {
    CGO_ENABLED = "1";
    NIX_DONT_SET_RPATH = "1";
  }
  // commonEnv;
  cgoBase = {
    env = if gpuSupport then cgoEnv else commonEnv // { CGO_ENABLED = "0"; };
  };

  common = {
    version = "0";
    src = pkgs.lib.cleanSource ../tinfoil;
    vendorHash = "sha256-WN4K38LWWdDDdRonXXjtj4AtwT019sZbfM11gDBIv3U=";
    ldflags = [
      "-s"
      "-w"
    ];
    tags = pkgs.lib.optional gpuSupport "tinfoil_gpu";
    allowedReferences = [ ];
    doCheck = false;
  };

  buildCgoCommand =
    attributes:
    buildGoModule (
      common
      // cgoBase
      // {
        ldflags = common.ldflags ++ pkgs.lib.optionals gpuSupport [
          "-linkmode=external"
          "-extldflags=-Wl,--build-id=none,--dynamic-linker=/lib64/ld-linux-x86-64.so.2"
        ];
      }
      // attributes
    );

  runtime = buildCgoCommand {
    pname = "tinfoil-runtime";
    subPackages = [
      "cmd/boot"
      "cmd/containers"
      "cmd/egress"
      "cmd/network-hook"
      "cmd/pid1"
      "cmd/shim"
      "cmd/time"
      "cmd/volumeworker"
    ];
    postInstall = ''
      for command in boot containers egress network-hook pid1 shim time; do
        mv "$out/bin/$command" "$out/bin/tinfoil-$command"
      done
      mv "$out/bin/volumeworker" "$out/bin/tinfoil-volume-worker"
    '';
  };

  debugPID1 = buildCgoCommand {
    pname = "tinfoil-debug-pid1";
    subPackages = [ "cmd/pid1" ];
    tags = common.tags ++ [ "tinfoil_debug_image" ];
    postInstall = ''
      mv "$out/bin/pid1" "$out/bin/tinfoil-pid1"
    '';
  };

  initrd = buildGoModule (
    common
    // {
      pname = "tinfoil-initrd";
      subPackages = [ "cmd/initrd" ];
      tags = [ ];
      env = commonEnv // {
        CGO_ENABLED = "0";
      };
      postInstall = ''
        mv "$out/bin/initrd" "$out/bin/tinfoil-initrd"
      '';
    }
  );

  egressTest = buildGoModule (common // {
    pname = "tinfoil-egress-integration";
    env = commonEnv // { CGO_ENABLED = "0"; };
    buildPhase = ''
      go test -c -trimpath -ldflags="-s -w -buildid=" -o egress.test ./cmd/egress
    '';
    installPhase = ''install -Dm0755 egress.test "$out/bin/egress.test"'';
  });

  checkSource = pkgs.lib.fileset.toSource {
    root = ../.;
    fileset = pkgs.lib.fileset.unions [
      ../image
      ../repart.d
      ../tinfoil
    ];
  };

  checks = buildGoModule {
    pname = "tinfoil-checks";
    version = "0";
    src = checkSource;
    sourceRoot = "source/tinfoil";
    inherit (common) vendorHash;
    env = cgoEnv;
    doCheck = true;
    buildPhase = "true";
    checkPhase = ''
      runHook preCheck
      for tags in "" tinfoil_gpu; do
        go test -tags="$tags" ./...
        go test -race -tags="$tags" ./cmd/pid1 ./internal/boot/...
        go test -tags="tinfoil_debug_image,$tags" ./cmd/pid1
        go vet -tags="$tags" ./...
      done
      go test -race -tags=tinfoil_gpu ./internal/nvml
      if go list -deps ./cmd/... | grep -E '/(nvml|nvidia)$'; then
        echo "CPU runtime includes GPU dependencies" >&2
        exit 1
      fi
      if go list -deps ./cmd/network-hook | grep -Ex 'net/http|crypto/tls'; then
        echo "privileged network hook links HTTP or TLS" >&2
        exit 1
      fi
      if go list -deps ./cmd/network-hook ./cmd/egress | grep -Fx tinfoil/internal/runtimeconfig; then
        echo "network service links the workload configuration parser" >&2
        exit 1
      fi
      # The runtime reads JSON only: no command may link a YAML parser.
      for tags in "" tinfoil_gpu; do
        deps="$(go list -deps -tags="$tags" ./cmd/...)"
        if grep -i yaml <<<"$deps"; then
          echo "runtime links a YAML parser" >&2
          exit 1
        fi
      done
      runHook postCheck
    '';
    installPhase = "touch $out";
  };
in
{
  inherit checks egressTest;
  packages = {
    "debug-pid1" = debugPID1;
    "runtime-go" = runtime;
    "tinfoil-initrd" = initrd;
  };
}
