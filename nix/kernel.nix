{
  pkgs,
  gpuSupport,
  debugConsole ? false,
}:

let
  inherit (pkgs) lib;

  version = "7.0.0";
  release = "7.0.0-48-generic";
  buildTimestamp = "Tue Jan  1 00:00:00 UTC 1980";
  policyConfigs = [
    ../kernel/config.d/10-tinfoil-cvm-policy.config
    (if gpuSupport then ../kernel/config.d/15-gpu.config else ../kernel/config.d/15-cpu.config)
    ../kernel/config.d/20-console-common.config
  ] ++ [
    (if debugConsole then
      ../kernel/config.d/20-debug-console.config
    else
      ../kernel/config.d/20-production-console.config)
  ];
  policyConfigArgs = lib.concatMapStringsSep " " (path: "${path}") policyConfigs;

  sourceDeb = import ./fetch-snapshot.nix { inherit pkgs; } {
    url = "https://snapshot.ubuntu.com/ubuntu/20261209T000000Z/pool/main/l/linux/linux-source-7.0.0_7.0.0-48.48_all.deb";
    hash = "sha256-+DDhlf2A+5M+26GrGF5HaBGpYbvv7odImy1KZ5IbqyI=";
  };

  source =
    pkgs.runCommand "linux-source-7.0.0-48.48"
      {
        nativeBuildInputs = [
          pkgs.dpkg
          pkgs.gnutar
          pkgs.xz
        ];
      }
      ''
        mkdir unpack "$out"
        dpkg-deb -x ${sourceDeb} unpack
        source_tarball=$(find unpack/usr/src/linux-source-${version} \
          -maxdepth 1 -type f -name 'linux-source-*.tar.*' -print -quit)
        test -n "$source_tarball"
        tar -xf "$source_tarball" \
          --strip-components=1 -C "$out"
      '';

  patchedSource = pkgs.applyPatches {
    name = "linux-source-${version}-tinfoil";
    src = source;
    patches = [
      ./patches/kernel-ignore-host-paravirtual-features.patch
      ./patches/kernel-disable-virtio-pci-admin-legacy.patch
      ./patches/kernel-tdx-fast-quote-polling.patch
      ./patches/kernel-require-protected-time.patch
      ./patches/kernel-secure-tsc-frequency.patch
      ./patches/kernel-vsock-rx-batching.patch
      ./patches/kernel-vsock-hash-peer-port.patch
      ./patches/kernel-vsock-shared-rx-ring.patch
      ./patches/kernel-unix-inet.patch
      ./patches/kernel-x86-optional-perf.patch
      ./patches/kernel-no-netdev.patch
      ./patches/kernel-unix-inet-options.patch
      ./patches/kernel-unix-inet-stream.patch
      ./patches/kernel-unix-inet-reuseport.patch
      ./patches/kernel-unix-inet-multicast.patch
      ./patches/kernel-unix-inet6.patch
      ./patches/kernel-net-view.patch
      ./patches/kernel-net-proc.patch
      ./patches/kernel-net-sysctl.patch
    ];
  };

  configFile = pkgs.stdenv.mkDerivation {
    pname = "tinfoil-linux-config";
    inherit version;
    src = patchedSource;
    nativeBuildInputs = [
      pkgs.bash
      pkgs.bison
      pkgs.flex
      pkgs.gawk
      pkgs.gnumake
      pkgs.pahole
      pkgs.pkg-config
    ];
    dontConfigure = true;
    buildPhase = ''
      runHook preBuild
      install -Dm0644 ${../kernel/tinfoil-cvm-7.0.defconfig} \
        arch/x86/configs/tinfoil_cvm_defconfig
      make KERNELVERSION=${version} tinfoil_cvm_defconfig
      scripts/kconfig/merge_config.sh -m \
        .config ${policyConfigArgs}
      make KERNELVERSION=${version} olddefconfig
      ${pkgs.bash}/bin/bash ${../kernel/check-config.sh} \
        .config ${policyConfigArgs}
      runHook postBuild
    '';
    installPhase = ''
      runHook preInstall
      install -Dm0644 .config "$out"
      runHook postInstall
    '';
  };

  uncheckedKernel = pkgs.linuxManualConfig {
    pname = "tinfoil-linux";
    inherit version;
    src = patchedSource;
    configfile = configFile;
    config = {
      CONFIG_MODULES = if gpuSupport then "y" else "n";
      CONFIG_RUST = "n";
    };
    modDirVersion = release;
    kernelPatches = [
      {
        name = "disable-build-id";
        patch = ./patches/kernel-disable-build-id.patch;
      }
      {
        name = "gate-efi-smbios-on-dmi";
        patch = ./patches/kernel-gate-efi-smbios-on-dmi.patch;
      }
    ];
    extraMakeFlags = [
      "KBUILD_BUILD_USER=tinfoil"
      "KBUILD_BUILD_HOST=tinfoil-builder"
      "KERNELVERSION=${version}"
    ];
  };

  kernel = uncheckedKernel.overrideAttrs (old: {
    buildFlags =
      builtins.filter (flag: !(lib.hasPrefix "KBUILD_BUILD_VERSION=" flag)) (old.buildFlags or [ ])
      ++ [
        "KBUILD_BUILD_VERSION=1"
      ];
    preBuild = (old.preBuild or "") + ''
      export KBUILD_BUILD_TIMESTAMP='${buildTimestamp}'
      export KCFLAGS="''${KCFLAGS:-} -ffile-prefix-map=$buildRoot=/build -fmacro-prefix-map=$buildRoot=/build -fdebug-prefix-map=$buildRoot=/build"
      export KAFLAGS="''${KAFLAGS:-} -Wa,--debug-prefix-map=$buildRoot=/build"
    '';
    postInstall = (old.postInstall or "") + lib.optionalString gpuSupport ''
      find "$dev/lib/modules/${release}/build" -type f -name '*.cmd' \
        -exec sed -i "s|$buildRoot|/build|g" {} +
    '';
    postConfigure = (old.postConfigure or "") + ''
      ${pkgs.bash}/bin/bash ${../kernel/check-config.sh} \
        "$buildRoot/.config" ${policyConfigArgs}
    '';
  });

  artifacts =
    pkgs.runCommand "tinfoil-kernel-${release}-artifacts"
      {
        allowedReferences = [ ];
        nativeBuildInputs = [ pkgs.coreutils ];
      }
      ''
        mkdir "$out"
        install -m0644 ${kernel}/bzImage "$out/tinfoil-custom.vmlinuz"
        install -m0644 ${configFile} "$out/config"
        ${lib.optionalString gpuSupport ''
        install -m0644 ${kernel.dev}/lib/modules/${release}/build/Module.symvers "$out/Module.symvers"
        install -m0644 ${kernel.modules}/lib/modules/${release}/modules.builtin "$out/modules.builtin"
        ''}
        printf '%s\n' '${release}' > "$out/kernel.release"
        (cd "$out" && sha256sum \
          tinfoil-custom.vmlinuz config ${lib.optionalString gpuSupport "Module.symvers modules.builtin"} kernel.release \
          > checksums.sha256)
      '';
in
{
  inherit artifacts release;
  kernelPackages = pkgs.linuxPackagesFor kernel;
}
