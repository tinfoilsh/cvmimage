{ pkgs }:

let
  regorusRevision = "c7bf460bc160c96e38048296e5708943d2e43909";

  source = name: url: hash: pkgs.fetchzip {
    inherit url hash;
    name = "${name}-source";
  };

  attestationSdk = source "attestation-sdk"
    "https://github.com/NVIDIA/attestation-sdk/archive/da4949b4cd8e9ab95a27fced2eb08163877786a3.tar.gz"
    "sha256-XSMVVrAlCTC9rMiShiqLMey8JJusEbeYr7KBORQSMK8=";
  cli11 = source "cli11"
    "https://github.com/CLIUtils/CLI11/archive/bfffd37e1f804ca4fae1caae106935791696b6a9.tar.gz"
    "sha256-q5q6TgSex0xjdWFf/4e6dhrN0qWPDjIgWBpdkCTlLys=";
  jwtCpp = source "jwt-cpp"
    "https://github.com/Thalhammer/jwt-cpp/archive/e71e0c2d584baff06925bbb3aad683f677e4d498.tar.gz"
    "sha256-neOCARLkeB1kCYGIkm5BKK+MWF1T830xRNzpdE0SSWM=";
  fmtSource = source "fmt"
    "https://github.com/fmtlib/fmt/archive/e69e5f977d458f2650bb346dadf2ad30c5320281.tar.gz"
    "sha256-pEltGLAHLZ3xypD/Ur4dWPWJ9BGVXwqQyKcDWVmC3co=";
  spdlogSource = source "spdlog"
    "https://github.com/gabime/spdlog/archive/27cb4c76708608465c413f6d0e6b8d99a4d84302.tar.gz"
    "sha256-F7khXbMilbh5b+eKnzcB0fPPWQqUHqAYPWJb83OnUKQ=";
  jsonSource = source "json"
    "https://github.com/nlohmann/json/releases/download/v3.12.0/json.tar.xz"
    "sha256-tOInM4YYi/cbHCWP2R0jlFzlaTN0ZVgHFMWagz9Wnvk=";
  zcborSource = source "zcbor"
    "https://github.com/NordicSemiconductor/zcbor/archive/bd28ef9fc2abe154cb420c232910a1a9f8258114.tar.gz"
    "sha256-ADoxsuqgRGyeSGp1vjYPzqX5h7mIsy4wOtiUFF0IvCg=";
  opensslSource = source "openssl"
    "https://github.com/openssl/openssl/releases/download/openssl-3.6.4/openssl-3.6.4.tar.gz"
    "sha256-w5uwijJ/OnGwaBnpI37QUFd+qjzuncFC4VgyFGIez8A=";
  libxml2Source = source "libxml2"
    "https://download.gnome.org/sources/libxml2/2.15/libxml2-2.15.4.tar.xz"
    "sha256-4N3UrekDuHMtY2ZnUxWjJSfrOiAof3IaHKxtbRcznRo=";
  xmlsecSource = source "xmlsec"
    "https://github.com/lsh123/xmlsec/releases/download/xmlsec-1_2_39/xmlsec1-1.2.39.tar.gz"
    "sha256-v4gbjei20nkgCLOUyOvEkx9vT3TcfaVfHQ7wbVQx56A=";
  curlSource = source "curl"
    "https://github.com/curl/curl/releases/download/curl-8_22_0/curl-8.22.0.tar.gz"
    "sha256-3GBq7T5iU08VargRfd86qmAnheWRRd7ijH55PCw+ghY=";
  regorusSource = source "regorus"
    "https://github.com/microsoft/regorus/archive/${regorusRevision}.tar.gz"
    "sha256-bb4rCGFItwXQB+JlIObzkVOfEi8y+PFR3xMufTwB94U=";

  regorusFfi = pkgs.rustPlatform.buildRustPackage {
    pname = "regorus-ffi";
    version = "0.2.2";
    src = regorusSource;
    cargoRoot = "bindings/ffi";
    buildAndTestSubdir = "bindings/ffi";
    cargoLock.lockFile = ./locks/regorus.Cargo.lock;
    env.CARGO_INCREMENTAL = "0";
    patches = [ ./patches/regorus-pinned-revision.patch ];
    postPatch = ''
      cp ${./locks/regorus.Cargo.lock} bindings/ffi/Cargo.lock
      substituteInPlace build.rs \
        --replace-fail '@REGORUS_REVISION@' '${regorusRevision}'
    '';
    preBuild = ''
      export NIX_BUILD_CORES=1
      export RUSTFLAGS="--remap-path-prefix=$NIX_BUILD_TOP=/usr/src/regorus -C target-cpu=x86-64 -C codegen-units=1"
    '';
    buildFeatures = [ "regorus/semver" ];
    doCheck = false;
    installPhase = ''
      runHook preInstall
      install -Dm0644 target/x86_64-unknown-linux-gnu/release/libregorus_ffi.a \
        "$out/lib/libregorus_ffi.a"
      install -Dm0644 bindings/ffi/regorus.h "$out/include/regorus.h"
      install -Dm0644 bindings/ffi/regorus.ffi.hpp "$out/include/regorus.ffi.hpp"
      runHook postInstall
    '';
  };

  nvattestBuilt = pkgs.stdenv.mkDerivation {
    pname = "nvattest";
    version = "2.1.0";
    src = attestationSdk;
    patches = [
      ./patches/nvattest-pinned-sources.patch
      ./patches/nvattest-ca-bundle.patch
      ./patches/nvattest-explicit-runtime-links.patch
    ];
    postPatch = ''
      substituteInPlace nv-attestation-sdk-cpp/CMakeLists.txt \
        --replace-fail '@REGORUS_LIBRARY@' '${regorusFfi}/lib/libregorus_ffi.a' \
        --replace-fail '@REGORUS_INCLUDE@' '${regorusFfi}/include' \
        --replace-fail '@OPENSSL_SOURCE@' '${opensslSource}' \
        --replace-fail '@OPENSSL_PATCH@' '${./patches/openssl-reproducible-buildinfo.patch}' \
        --replace-fail '@PERL@' '${pkgs.perl}/bin/perl' \
        --replace-fail '@LIBXML2_SOURCE@' '${libxml2Source}' \
        --replace-fail '@XMLSEC_SOURCE@' '${xmlsecSource}' \
        --replace-fail '@CURL_SOURCE@' '${curlSource}'
    '';
    nativeBuildInputs = [
      pkgs.cmake
      pkgs.perl
      pkgs.pkg-config
      pkgs.patchelf
    ];
    buildInputs = [
      pkgs.zlib
    ];
    cmakeDir = "../nv-attestation-cli";
    cmakeFlags = [
      "-DBUILD_TESTING=OFF"
      "-DBUILD_EXAMPLES=OFF"
      "-DFETCHCONTENT_FULLY_DISCONNECTED=ON"
      "-DFETCHCONTENT_SOURCE_DIR_CLI11=${cli11}"
      "-DFETCHCONTENT_SOURCE_DIR_JSON=${jsonSource}"
      "-DFETCHCONTENT_SOURCE_DIR_JWT-CPP=${jwtCpp}"
      "-DFETCHCONTENT_SOURCE_DIR_FMT=${fmtSource}"
      "-DFETCHCONTENT_SOURCE_DIR_SPDLOG=${spdlogSource}"
      "-DFETCHCONTENT_SOURCE_DIR_ZCBOR=${zcborSource}"
      "-DCMAKE_INSTALL_PREFIX=/usr"
      "-DCMAKE_INSTALL_BINDIR=bin"
      "-DCMAKE_INSTALL_LIBDIR=lib"
      "-DCMAKE_INSTALL_INCLUDEDIR=include"
      "-DCMAKE_SKIP_RPATH=ON"
      "-DCMAKE_EXE_LINKER_FLAGS=-Wl,--build-id=none"
      "-DCMAKE_SHARED_LINKER_FLAGS=-Wl,--build-id=none"
    ];
    enableParallelBuilding = false;
    dontPatchELF = true;
    # The published binary and library must not depend on the Nix store.
    allowedReferences = [ ];
    env = {
      SOURCE_DATE_EPOCH = "0";
      # Never seed self-referential -rpath tokens into NIX_LDFLAGS. The
      # external openssl/libxml2/xmlsec/curl steps keep default store rpaths so their
      # configure-time test binaries run; only the final link is rpath-free.
      NIX_NO_SELF_RPATH = "1";
    };
    preConfigure = ''
      prefixMap="-ffile-prefix-map=$NIX_BUILD_TOP=/usr/src/nvattest -fmacro-prefix-map=$NIX_BUILD_TOP=/usr/src/nvattest -fdebug-prefix-map=$NIX_BUILD_TOP=/usr/src/nvattest"
      export CFLAGS="''${CFLAGS:-} $prefixMap -march=x86-64 -mtune=generic"
      export CXXFLAGS="''${CXXFLAGS:-} $prefixMap -march=x86-64 -mtune=generic"
      export NIX_CFLAGS_COMPILE="''${NIX_CFLAGS_COMPILE:-} $prefixMap -march=x86-64 -mtune=generic"
    '';
    buildPhase = ''
      runHook preBuild
      cmake --build . --target xmlsec_external curl_external --parallel 1
      NIX_DONT_SET_RPATH=1 cmake --build . --target nvattest --parallel 1
      runHook postBuild
    '';
    installPhase = ''
      runHook preInstall
      install -Dm0755 nvattest "$out/usr/bin/nvattest"
      install -Dm0644 nv-attestation-sdk-build/libnvat.so.2.1.0 \
        "$out/usr/lib/x86_64-linux-gnu/libnvat.so.2.1.0"
      strip --strip-unneeded \
        "$out/usr/bin/nvattest" \
        "$out/usr/lib/x86_64-linux-gnu/libnvat.so.2.1.0"
      patchelf --set-interpreter /lib64/ld-linux-x86-64.so.2 \
        --remove-rpath "$out/usr/bin/nvattest"
      patchelf --remove-rpath \
        "$out/usr/lib/x86_64-linux-gnu/libnvat.so.2.1.0"
      runHook postInstall
    '';
    doCheck = false;
  };
in
{
  nvattest = nvattestBuilt;
}
