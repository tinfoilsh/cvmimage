{ pkgs }:

let
  kernel = import ./kernel.nix {
    inherit pkgs;
    gpuSupport = false;
    debugConsole = true;
  };
  probe = pkgs.pkgsStatic.stdenv.mkDerivation {
    name = "inet-broker-probe";
    dontUnpack = true;
    buildPhase = ''
      cp ${../kernel/inet-broker/inet_broker.h} inet_broker.h
      $CC -std=gnu11 -O2 -Wall -Wextra -Werror -pthread -I. \
        ${../kernel/inet-broker/test.c} ${../kernel/inet-broker/parity.c} -o probe
    '';
    installPhase = ''
      install -Dm0755 probe "$out/bin/tinfoil-initrd"
    '';
  };
  egress = (import ./go.nix { inherit pkgs; gpuSupport = false; }).egressTest;
  baseInitrd = import ./initrd.nix { inherit pkgs; tinfoilInitrd = probe; };
  initrd = pkgs.runCommand "inet-broker-tests.cpio.zst" { allowedReferences = []; } ''
    mkdir -p usr/bin
    cp ${egress}/bin/egress.test usr/bin/
    touch -d @0 usr/bin/egress.test
    set -o pipefail
    echo usr/bin/egress.test | ${pkgs.cpio}/bin/cpio --quiet -o -H newc --owner=+0:+0 --reproducible > extra.cpio
    (${pkgs.zstd}/bin/zstd -qdc ${baseInitrd} && cat extra.cpio) \
      | ${pkgs.zstd}/bin/zstd -q -T1 -19 --no-progress -c > "$out"
  '';
in
pkgs.runCommand "inet-broker-test" {} ''
  mkdir "$out"
  ln -s ${kernel.artifacts}/tinfoil-custom.vmlinuz "$out/kernel"
  ln -s ${kernel.artifacts}/config "$out/config"
  ln -s ${initrd} "$out/initrd"
  ln -s ${egress}/bin/egress.test "$out/egress.test"
  ln -s ${probe}/bin/tinfoil-initrd "$out/probe"
''
