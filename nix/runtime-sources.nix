let
  nvidiaCompute = {
    name = "libnvidia-compute";
    url = "https://developer.download.nvidia.com/compute/cuda/repos/ubuntu2604/x86_64/libnvidia-compute_595.112.13-1ubuntu1_amd64.deb";
    sha256 = "07d93e65da5005cf69ac9df6ce31c31ee221eb811d954141a85dba3d9d06c1a4";
  };
in
{
  busybox = {
    name = "busybox-static";
    url = "https://snapshot.ubuntu.com/ubuntu/20261209T000000Z/pool/main/b/busybox/busybox-static_1.37.0-7ubuntu1_amd64.deb";
    sha256 = "fd605342f62268753076aa7d9321ff098b36ba53e47434145a9aedc28fd141a4";
  };

  docker = {
    name = "docker-29.10.1-static";
    url = "https://download.docker.com/linux/static/stable/x86_64/docker-29.10.1.tgz";
    sha256 = "sha256-BhZCBZ+n8u2bLwSjJ6lRz/QklYXPBLJmHCplORl8mWI=";
  };

  nvidiaDebs = [
    { name = "libnvidia-cfg1"; url = "https://developer.download.nvidia.com/compute/cuda/repos/ubuntu2604/x86_64/libnvidia-cfg1_595.112.13-1ubuntu1_amd64.deb"; sha256 = "05b92e6f40d0d19d707126e75f56923f33459dad3c38a07834a3d7e2bf57a45a"; }
    nvidiaCompute
    { name = "libnvidia-gpucomp"; url = "https://developer.download.nvidia.com/compute/cuda/repos/ubuntu2604/x86_64/libnvidia-gpucomp_595.112.13-1ubuntu1_amd64.deb"; sha256 = "4497eb7f11616477aa9d524e299014fd5db17af4b839bbbb9f73551f545f0414"; }
    { name = "libnvidia-nscq"; url = "https://developer.download.nvidia.com/compute/cuda/repos/ubuntu2604/x86_64/libnvidia-nscq_595.112.13-1ubuntu1_amd64.deb"; sha256 = "ac7e99e43a3648b1418d2cfbb7ba130ec71b10bb92174a078f7a8cbc92de35a4"; }
    { name = "nvidia-container-toolkit-base"; url = "https://developer.download.nvidia.com/compute/cuda/repos/ubuntu2604/x86_64/nvidia-container-toolkit-base_1.19.1-1_amd64.deb"; sha256 = "3ee2a9202294fdd27cd79e23f35b7a1f24ea0fa934ab03229f25c89b3245defe"; }
    { name = "nvidia-fabricmanager"; url = "https://developer.download.nvidia.com/compute/cuda/repos/ubuntu2604/x86_64/nvidia-fabricmanager_595.112.13-1ubuntu1_amd64.deb"; sha256 = "1bb98a2c38a6c37a93aa31696b1bbb6a705b411a7f1b6efa92ff9f7ab2238062"; }
    { name = "nvidia-firmware"; url = "https://developer.download.nvidia.com/compute/cuda/repos/ubuntu2604/x86_64/nvidia-firmware_595.112.13-1ubuntu1_amd64.deb"; sha256 = "1a7eafc53316262800d55c804a5d13b34941cebb50e5b351abf38ab96b88f632"; }
    { name = "nvidia-persistenced"; url = "https://developer.download.nvidia.com/compute/cuda/repos/ubuntu2604/x86_64/nvidia-persistenced_595.112.13-1ubuntu1_amd64.deb"; sha256 = "ca2d5e56e8ea296e99871e21ffc48a51d4fd922c0a195d71cdc56cadb3b0109d"; }
  ];

  inherit nvidiaCompute;
}
