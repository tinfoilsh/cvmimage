{ pkgs, gpuSupport }:

let
  fetchSnapshot = import ./fetch-snapshot.nix { inherit pkgs; };

  packageUrlPrefix = "https://snapshot.ubuntu.com/ubuntu/20261209T000000Z";

  packageIndex =
    {
      timestamp,
      pocket,
      component,
      sha256,
    }:
    fetchSnapshot {
      name = "${timestamp}-${pocket}-${component}-Packages.xz";
      url = "https://snapshot.ubuntu.com/ubuntu/${timestamp}T000000Z/dists/${pocket}/${component}/binary-amd64/Packages.xz";
      inherit sha256;
    };

  packageIndexes = [
    (packageIndex {
      timestamp = "20261209";
      pocket = "resolute";
      component = "main";
      sha256 = "ed9ac41cb263efaecc5a06a0742dc56570e2fb5ff94c4f2e4b2fbdcddd73cf24";
    })
    (packageIndex {
      timestamp = "20261209";
      pocket = "resolute";
      component = "restricted";
      sha256 = "147c90b597ef6c1d1480f9cfe44f49201e9c2c0a1071f3ebec9e4de51690ccbd";
    })
    (packageIndex {
      timestamp = "20261209";
      pocket = "resolute";
      component = "universe";
      sha256 = "1587be86d66d38542325215e0e109f75bd695c8f24d793ace2762038a6ad581e";
    })
    (packageIndex {
      timestamp = "20261209";
      pocket = "resolute";
      component = "multiverse";
      sha256 = "649e6c37f2c1fa6b2d5081bc7714c9e2ad66083005bb80fab34c3c537781a1c9";
    })
    (packageIndex {
      timestamp = "20261209";
      pocket = "resolute-updates";
      component = "main";
      sha256 = "3ae4b68f68f339e1a7042a9030e703ee3414a04b0654573d20f5e0c983c2b0ee";
    })
    (packageIndex {
      timestamp = "20261209";
      pocket = "resolute-updates";
      component = "restricted";
      sha256 = "8e2c1aa6e82ce3cdba4523666d3f9f3ced2b071e3d876ec8ddc0da820c9c3189";
    })
    (packageIndex {
      timestamp = "20261209";
      pocket = "resolute-updates";
      component = "universe";
      sha256 = "bb2cc11a798992d982ea0f19c7855d58d79ed32c9336246f3cf34c976bbd2212";
    })
    (packageIndex {
      timestamp = "20261209";
      pocket = "resolute-updates";
      component = "multiverse";
      sha256 = "13ed22f0be52af01a4a88b7eed91fe5d680b45c2277fd9c38e7c05412a49955f";
    })
    (packageIndex {
      timestamp = "20261209";
      pocket = "resolute-security";
      component = "main";
      sha256 = "8b72061cf6508003ee3217ffd93c36aafbff7a8f18eb0afeca8a8e8f5b408d5b";
    })
    (packageIndex {
      timestamp = "20261209";
      pocket = "resolute-security";
      component = "restricted";
      sha256 = "2a09abfba13ebc19d52d34fc94a1a76b013bc3af411142750509874049e89453";
    })
    (packageIndex {
      timestamp = "20261209";
      pocket = "resolute-security";
      component = "universe";
      sha256 = "852e561a2be5b0898781f337a81377d55a718dc68e82d9f92dd2b67c31fe543c";
    })
    (packageIndex {
      timestamp = "20261209";
      pocket = "resolute-security";
      component = "multiverse";
      sha256 = "6db349e1dc310883016e574df1ae9556e50fb41808857b77eb3bc9455c1ab742";
    })
  ];

  packageNames = [
    "ca-certificates"
    "e2fsprogs"
    "iproute2"
    "nftables"
    "libc6"
    "libc-bin"
    "libcap2"
    "libgcc-s1"
    "zlib1g"
    "libseccomp2"
  ] ++ pkgs.lib.optionals gpuSupport [
    "libxml2-16"
    "libstdc++6"
    "libtirpc3t64"
    "libtirpc-common"
  ];
in
{
  lock = pkgs.vmTools.debClosureGenerator {
    name = "cvmimage-runtime-packages-lock";
    packagesLists = packageIndexes;
    urlPrefix = packageUrlPrefix;
    packages = packageNames;
  };

  packages = pkgs.lib.flatten (import (if gpuSupport then ./runtime-packages-gpu-lock.nix else ./runtime-packages-lock.nix) { fetchurl = fetchSnapshot; });
}
