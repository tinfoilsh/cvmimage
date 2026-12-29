# Measured runtime policy

`image/rootfs` contains fixed files that the additive rootfs copies byte-for-byte
as root-owned declarations. It does not define package extraction, runtime
directories, sysctls, systemd policy, or NVIDIA compatibility behavior.

The non-root accounts are `tinfoil-egress` (144:144), which the relay runs
as, and `nvidia-persistenced` (143:143). Every account is locked and
non-login. Resolver bytes must remain identical to the fixed resolver contract
used by `tinfoil-boot`.

The measured daemon policy includes these mode `0644` files:

- `/etc/containerd/config.toml` disables containerd families outside the Docker
  runtime path, including CRI/sandbox, transfer/image-verifier, tracing,
  restart-monitor, and unused snapshotter plugins. It places mutable daemon
  state below the private ramdisk and is installed only by the additive rootfs.
- `/etc/docker/daemon.json` disables Docker's bridge, firewall rules and IP
  forwarding, enables no-new-privileges and the containerd snapshotter, and
  registers only the pinned NVIDIA runtime by absolute path.
- `/etc/nvidia-container-runtime/config.toml` prevents runtime module loading,
  exposes only compute and utility capabilities, invokes only the pinned
  `runc` path, consumes only `/var/run/cdi` specifications, and rejects
  container-selected `ldconfig` execution. Its `@/sbin/ldconfig` value is
  host-relative under the pinned toolkit contract and resolves to the
  `ldconfig` executable provided by Ubuntu's required `libc-bin` package.
- `/usr/share/nvidia/nvswitch/fabricmanager.cfg` preserves the pinned package
  configuration except for two deviations: it disables daemonization and sets
  the fixed command socket to `/run/nvidia-fabricmanager/socket`. PID 1
  invokes Fabric Manager directly as a supervised foreground process and
  requires both its live PID file and this Unix socket before continuing.

The NVIDIA bootstrap publishes `/var/run/cdi/nvidia.yaml` atomically for the
runtime's fixed `nvidia.com/gpu` CDI kind. Legacy, CSV, hook compatibility, and
alternate OCI runtimes are not configured.

Container configuration is fail closed by default. Non-admin workloads cannot request
host IPC, host PID namespaces, raw host devices, arbitrary containerd runtime
aliases, or capability additions outside `IPC_LOCK`, `NET_BIND_SERVICE`,
`SYS_NICE`, `SETUID`, `SETGID`, and `KILL`. With the last three, a container's
root process can run each of its workers under a user id of its own and end
them. The NVIDIA runtime requires an explicit GPU selection bounded by
the attested top-level GPU count; boolean, zero, negative, duplicate, and
out-of-range selections are rejected.

## Attested workload keys

The measured `attested-keys` list declares `{id, key, uid?, gid?}` and each
`containers[].keys` list grants one declared ID to exactly one container.
Algorithms are `ecdsa-p256`, `ed25519`, and `x25519`. Boot generates every key
once per CVM boot in private tmpfs; shim and container restarts keep it and a
reboot rotates it. A grant bind-mounts `/run/tinfoil/keys/<id>` read-only with
`private_key.pem` (PKCS#8, mode 0600) and `public_key.pem` (SPKI) owned by the
measured UID/GID. Every v3 quote endorses each key as a `crypto_material` entry
using the declared ID and `https://tinfoil.sh/key/spki/v1` with full SPKI DER as
lowercase hex. The runtime never emits SSH or other application encodings.

Containers with `attestation: true` can request fresh v3 evidence from the shim
through `/tinfoil/attestation.sock`, including without an attached network.
Access is disabled by default:

```sh
curl --unix-socket /tinfoil/attestation.sock \
  "http://localhost/.well-known/tinfoil-attestation?nonce=${NONCE}"
```

`NONCE` must be the verifier's 32-byte challenge encoded as 64 hexadecimal
characters. The socket serves only attestation GET requests and returns HTTP
503 until attestation is ready. The verifier must also check
the approved measurements and bind authentication to an endorsed key; fetching
a quote does not identify the requesting container.

## CVM administrator containers

`cvm_admin: true` in the measured container config selects a fixed administrative
profile: UID/GID `0:0`, Docker privileged mode, and no-new-privileges explicitly
disabled. It does not share host PID/network namespaces or mount host runtime
sockets or the host filesystem. Its container rootfs
defaults to writable (`read_only: true` can still be requested). This is
administration of the **whole CVM**, including its workloads, secrets, and guest
firewall, not a stronger form of isolated container root. Kernel module loading
remains locked, and the verified CVM root disk is not made writable. The kernel
is built without io_uring and performance counters, so `io_uring_setup` and
`perf_event_open` fail here too; Docker's seccomp profile already refuses
io_uring to every other container.

An administrator container also gets the CVM's lifecycle socket at
`/run/tinfoil/lifecycle/lifecycle.sock`. One `SOCK_SEQPACKET` datagram holding
the ASCII byte `s` shuts the CVM down the way the host's shutdown request does.
The response is plain `ok`, `rejected`, or `failed`.

Admin containers use declared `networks` and `ports` like ordinary
workloads. An
`egress: open` network provides Internet access; published ports
are reachable through the shim's authenticated, attested CONNECT tunnel.
A published TCP port that `cvm-network.inbound-ports` also lists is reachable
without it: `tinfoil-egress` takes that port from the host and passes it to
the container, with no authentication of its own, so whatever listens there
must do its own. Direct SSH is the usual case: publishing guest port 22 and
setting `cvm-network.inbound-ports: [22]`. This works for ordinary containers
too, without changing their user or privileges or needing a network. For
example, `ports: ["22:2223"]` exposes a non-root SSH server on container port
2223.
The debug toolbox keeps port 2222 and suppresses this exception. Images may run an inner Docker daemon with its own Unix socket,
so `docker ps` does not show the SSH wrapper; the kernel has no network
stack, so its containers have no network of their own: one that shares the
admin container's network namespace shares its address and ports, and any
other reaches nothing.
Guest network rules are
not a security boundary against the CVM administrator.

Persistence is unchanged: Docker's writable layers, downloaded images, and
ordinary Docker volumes live in RAM and do not survive CVM reboot. Only an
attached storage volume provides durable workspace data after reattachment and
unlock. Container restart retains its writable layer; container recreation does
not. No volume is required for an entirely ephemeral admin environment.

With Docker-in-Docker, bind-mount sources are paths inside the admin container,
so a volume mounted at `/workspace` can be used directly by its inner daemon.
The image owns that daemon's lifecycle and can reset its RAM-backed state on
container restart too. For example,
the following fragment supplements the normal pinned-image, shim and SSH-key
configuration (the image must serve SSH on port 22 with the granted host key):

```yaml
attested-keys:
  - id: host-ssh
    key: ecdsa-p256
cvm-network:
  inbound-ports: [22]
networks:
  dev:
    egress: open
volumes:
  - name: workspace
    owner: 0
    exec: true
containers:
  - name: sandbox
    image: <digest-pinned SSH image>
    cvm_admin: true
    networks: [dev]
    ports: ["22:22"]
    keys: [host-ssh]
    working_dir: /workspace
    persistent_volumes: [workspace:/workspace]
```

Admin permission does not enable debug mode, its config-reload API, console, or
host-supplied-secret exception. Existing debug-toolbox injection is unchanged.
The hosting service must use a `tinfoil-config` version that accepts `cvm_admin`;
older CVM images reject the field. Approve the new measured config before releasing
keys to it, and bind SSH authorization to an owner-controlled source.

## Ordinary workloads

The CVM has no network device and its kernel has no TCP/IP stack. Its vsock
transport is the only path to the host. Only `tinfoil-egress`, the relay, connects to the host
over it; it also listens there for what the host forwards to port 80, which a
certificate challenge answers, and to each port in `cvm-network.inbound-ports`.
The only other vsock socket is the shim's listener for port 443,
which PID 1 opens and hands over: Docker's own seccomp
profile and the policy of `containerd` and `dockerd` refuse `AF_VSOCK`, and
every network namespace created after boot has no vsock transport
(`net/vsock/child_ns_mode=local`). The CVM's own services reach their fixed
endpoints through the relay's Unix socket. `dockerd` pulls images through the
relay's proxy at `127.0.0.1:3128` in the CVM's own network namespace, which
also admits any name on port 443.

The kernel itself gives a process IPv4 TCP and UDP sockets, each of which
drives a Unix socket, without packets, in a namespace kept for its network
namespace that no process is in (`kernel/inet-broker/`). There are no IPv6 sockets:
`socket(AF_INET6, ...)` fails with `EAFNOSUPPORT`. Network devices do not exist
(`nix/patches/kernel-no-netdev.patch`): route netlink and the interface
ioctls describe `lo`, with `127.0.0.1`, and `eth0`, with the namespace's own
address, and route netlink shows a default route through `172.16.0.1` and no
other (`kernel/inet-broker/netview.c`); `/proc/net` has
no interface, route, TCP or UDP files, `/sys/class/net` does not exist, there
are no `net.ipv4` sysctls, and no port needs `CAP_NET_BIND_SERVICE`.
Landlock's TCP port rules apply to these sockets as to Linux's, and its scope
for abstract Unix sockets does not touch them. A
container runs in a network namespace of its own with no Docker network, and
the kernel takes one setting of that namespace, which only the CVM's own
root writes, once: its address, from `172.16.0.0/16`. Its hostname is its name, and the hosts file
gives its own and its peers' addresses. A socket binds to its namespace's
address, to a loopback one or to none in particular, and to no other; a
socket at an address and one at none in particular share a port, and two UDP
sockets do not share a port through `SO_REUSEADDR`, as an iperf3 UDP server
or socat's `UDP-LISTEN` with `fork` expects. Sockets of one user that set
`SO_REUSEPORT` before they bind share an address and port: whichever of them
asks first takes the next connection or datagram, with no balancing between
them and no datagram flow kept to one socket, they share buffer sizes and
timeouts, and none of them connects or shuts down while it shares. A port
that the kernel chose is not shared, and a socket that is already polled
when it binds, as one of Asio is from when it is opened, does not join the
others on a port. The
socket at an address takes what comes for that address ahead of
the one at none in particular, whichever user each runs as, so user ids do
not keep a container's ports from its own workers. `SO_BINDTODEVICE` takes
`eth0` and changes nothing, and refuses
`lo`. In the kernel nothing leaves a network namespace: what a socket sends
to an address that is neither a loopback one nor its namespace's own comes to
the relay, which knows the namespace by the gateway it came through and
carries it on. Whoever takes a connection or a datagram sees the address it
came from, which the relay states when it opens a socket in the receiving
namespace, and its port unless a connection the relay still holds has that
one. Nothing but data reaches a program through these sockets: it receives
no descriptor, credential or other control message on one, and nothing from
a sender that has no address and port. The relay, on its side, sees the
process id of whoever connects or sends to it, with root's user and group. A connect
the relay turns down fails with `ECONNREFUSED`, `ENETUNREACH`,
`EHOSTUNREACH` or `ETIMEDOUT` and no other error. The kernel keeps no
gateway of its own and looks no
namespace up: before a container's first process runs, a hook that Docker
adds from `/etc/cdi/tinfoil-network.json` runs `tinfoil-network-hook`. This
executable leaves a descriptor holder in the container's
network namespace and outside everything else of the container. The helper
opens `/dev/inet-broker`, which takes `CAP_SYS_ADMIN` outside every user and
PID namespace and makes Unix sockets where the IPv4 sockets of its opener's
network namespace have theirs; it has the device make the two gateways,
gives up every privilege, and hands the device and the gateways to the relay,
which serves them only if the kernel says the device is for the namespace
with that container's address and both gateways match the private transport
namespace cookie, socket type and bound name. Handing over the same gateways
again preserves UDP sessions. A replacement namespace gets a new cookie and
fresh sessions even if the container has the same address. The device
makes sockets only for a process outside every container. The relay has the
device make
the sockets it speaks for other addresses from, and PID 1 opens the one for
the CVM's own namespace before it takes the relay's privilege away. The
kernel binds each of those sockets itself, at a gateway or at an address
that is neither a loopback one nor the namespace's own, so the relay cannot
speak as a container to itself or take a container's own ports, and a socket
a container binds to a loopback address takes no connection or datagram from
the relay. The relay can still fill that socket's queue, so that local
senders find it full, and so learn that the port is bound.
The Unix sockets a container's processes make are in the container's own
namespace, where those names find nothing: the helper tries one from there,
and the container does not start if it finds a gateway. A container started
without that hook reaches only itself, and one whose helper ends before it
does keeps its network until the relay starts again.

The relay retains only `CAP_NET_BIND_SERVICE`. Its private mount namespace
exposes the network service directory under `/run` and covers the workload
ramdisk. Boot publishes the measured service endpoints there. The container
manager publishes the network policy there after validating the runtime config.
The relay can read those files and write its own listeners and public CA bundle.

A container reaches the containers it shares a declared
network with and no others. The CVM's own services, the shim and the relay among them,
reach every container from `172.16.0.1`, and no container reaches a listener
of theirs. A network namespace a workload makes for itself has no address and
reaches nothing. A datagram is dropped when the socket it is for has no room.

These sockets differ from Linux's in other ways too. While a connect waits for
the relay, a second `connect` says `EALREADY` and `getpeername` `ENOTCONN`,
and a TCP socket the relay refused does not connect again. `SO_DOMAIN` and
`SO_PROTOCOL` read 0. A socket bound to a
loopback address reaches nothing outside its namespace (`EINVAL`). A listener
holds twice its backlog, a non-blocking connect to a full one is refused, and
the first write after a peer's close fails with `EPIPE`. A connected UDP
socket whose datagram found no socket reads `ECONNREFUSED` once, from its next
send or receive or from `SO_ERROR`, and a UDP socket holds 1024 datagrams
unread.
`SO_PASSCRED`, `SO_PASSPIDFD`, `SO_PASSRIGHTS`, `SO_PASSSEC`,
`SO_TIMESTAMPING`, `SO_TXTIME` and socket filters are refused, as are control
messages that would split a datagram or ask for a completion. Setting
`IP_TOS`, `IP_TTL`, `IP_RECVERR`, `IP_MTU_DISCOVER`, `IP_FREEBIND`,
`IP_BIND_ADDRESS_NO_PORT`, `TCP_NODELAY`, `TCP_MAXSEG`,
`TCP_CORK`, `TCP_KEEPIDLE`, `TCP_KEEPINTVL`, `TCP_KEEPCNT`, `TCP_SYNCNT`,
`TCP_LINGER2`, `TCP_DEFER_ACCEPT`, `TCP_WINDOW_CLAMP`, `TCP_QUICKACK`,
`TCP_CONGESTION`, `TCP_USER_TIMEOUT`, `TCP_FASTOPEN`, `TCP_FASTOPEN_CONNECT`
or `TCP_NOTSENT_LOWAT` succeeds and changes nothing; `TCP_NODELAY` reads as
set, and any other IP or TCP option fails with `ENOPROTOOPT`. `IP_PKTINFO` gives a UDP receive the address its
datagram was for: the one the socket is bound at, else a loopback address
when the sender is in the namespace and the namespace's own when it is not,
on `lo` or `eth0` to match. There is no
`TCP_INFO`, `MSG_OOB`, `MSG_FASTOPEN`, `MSG_MORE` on UDP, error queue, splice
without a copy or `TIME_WAIT`. Route netlink sends no notices and lists no
IPv6 address, neighbor, rule or statistic; it takes a change only from
`CAP_NET_ADMIN` and only when the change asks for what already is, as bringing
`lo` up or giving it `127.0.0.1/8` does, and fails any other with `EPERM`. Of
the interface ioctls, `SIOCGIFCONF`, `SIOCGIFNAME`, `SIOCGIFINDEX`,
`SIOCGIFFLAGS`, `SIOCGIFMTU`, `SIOCGIFHWADDR`, `SIOCGIFADDR` and
`SIOCGIFNETMASK` answer, and the rest fail with `EOPNOTSUPP`.

A container whose networks are all closed reaches its peers and nothing else.
On an `egress: allowlist` network the hosts file maps each listed host to an
address in `198.18.0.0/15`, and no resolver answers: there and on a closed
network, looking up any other name fails at once. A connect to any
address in `172.16.0.0/16` that it does not reach, `172.16.0.1` included,
fails at once with `ENETUNREACH`, whether a container holds it or not, and a
datagram to one is dropped. The relay refuses any other
destination not listed, and drops datagrams to a group or to everyone and
those to a destination it refuses. A datagram to a peer's port that no socket
holds is dropped, not refused, and a peer's reset reads as the end of the
stream. Connections between containers end when the relay restarts.
A TCP `connect` to such an address succeeds once the relay has reached it and
fails once the relay has refused it or, after 30 seconds, given up on it; on a
non-blocking socket it returns `EINPROGRESS` until then. A UDP `connect` only
sets where the socket's datagrams go, and the relay takes each datagram on its
own. It gives each pair of a container socket and a destination a host socket
of its own, so to peer-to-peer hole punching the CVM is a symmetric NAT, holds
up to 256 such flows per container, makes room by ending the one its container
has been silent on longest, and ends any after two minutes without a datagram.
For a bare host or `tls://host:port` entry, the relay makes the TLS 1.3
connection itself, verifies the host's certificate against the image's roots,
and answers the container with a certificate from a CA it creates when it
starts; the CA's key never leaves the relay, and its certificate is
constrained to the listed hosts. A host that does not speak TLS 1.3 fails the
container's handshake with an `internal_error` alert, and a host that
redirects elsewhere, as `huggingface.co` does for model files, needs the hosts
it redirects to listed too. Those containers find the CA beside the
image's roots at `/run/tinfoil/egress-ca/ca-bundle.pem`, also named by
`SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE`, `CURL_CA_BUNDLE`,
`NODE_EXTRA_CA_CERTS`, `GIT_SSL_CAINFO` and `GRPC_DEFAULT_SSL_ROOTS_FILE_PATH`;
Java reads none of them and needs the CA imported into a copy of its trust
store. `tcp://` and `udp://` entries pass through unchanged.
On an `egress: open` network the relay carries TCP and UDP to any public IPv4
address, and DNS is an ordinary UDP flow to `1.1.1.1` and `1.0.0.1`.

A container may publish TCP ports with `ports: ["<host>:<container>"]`, which
requires a host port no other container claims and one the CVM does not listen
on itself (443, 80, and the debug toolbox's 2222). `cvm-network.inbound-ports`
lists the ports the host forwards; the relay connects each stream to the
port at the publishing container's address. The measurement says nothing about the published
service's own integrity or confidentiality; keeping it free of runtime
vulnerabilities is the deployer's job.

Every container image must be an OCI reference containing an immutable digest,
including in measured debug mode. The container manager pulls that exact
reference and verifies Docker's inspected repository digests before creating
the container; mutable tag-only references are always rejected during
configuration validation.

Encrypted models require an explicit `containers[].models` grant. Boot mounts
granted models outside the shared public ramdisk and the container manager
binds each model read-only at `/tinfoil/models/<name>` only in the named
containers. Ungranted plaintext model packs retain the legacy shared layout
for compatibility; adding a grant moves them to the isolated layout.

Docker keeps no container output outside debug mode: containers use the `none` logging driver, so `docker logs` fails instead of printing, and nothing a workload prints is stored in the CVM. In debug mode Docker keeps all of it, without a size limit, on the CVM's RAM disk beside images and the runtime's state.

## Locked storage volumes

A declared storage volume without `key-secret` starts with a read-only
placeholder. Writes fail with `EROFS` until unlock, including for root with
`CAP_DAC_OVERRIDE`. A CVM administrator with mount privileges can bypass this
restriction.

Unlocking propagates the writable encrypted filesystem into existing application
mounts without recreating the container. A failed unlock leaves the placeholder
read-only; preparing an already-unlocked volume leaves it writable.

The mount regression test uses an isolated namespace and tmpfs, not block devices.
Run it on Linux with `CAP_SYS_ADMIN`, from `tinfoil/`:

```sh
TINFOIL_VOLUME_MOUNT_TEST=1 go test -v -count=1 -run '^TestLockedMountPropagation$' ./internal/volume
```

### Temporary legacy volume unlock

New volumes use Argon2id. Boot unlocks through `key-secret` also use Argon2id;
they never fall back to the old format. Existing HKDF volumes can temporarily
be opened by explicitly requesting format 1 on their runtime control socket.
Format 1 only supports unlock and requires the original 64-byte key. It cannot
initialize a volume or convert one to Argon2id.

The socket is `/run/tinfoil/volumes/<name>/control.sock`, exposed to containers
that mount the volume through `persistent_volumes`. Send one `SOCK_SEQPACKET`
datagram containing `0x01`, the ASCII byte `u`, and the 64 raw key bytes. The
response is plain `ok`, `rejected`, or `failed`. Normal format 2 requests start
with `0x02` and use `u` to unlock or `i` to initialize. There is no default format
byte or automatic fallback between Argon2id and HKDF.

To use this path for a formerly boot-unlocked volume, remove its `key-secret`
entry and grant that secret to its owning container through `secrets`. The
container must unlock the volume before starting the application. Its UID/GID
must have access to the control socket according to the volume's `owner`.
For example, a container with Python, a `data` volume, and a base64 `DATA_KEY`
secret can run:

```sh
python3 - <<'PY'
import base64
import os
import socket

key = base64.b64decode(os.environ.pop("DATA_KEY").strip(), validate=True)
if len(key) != 64:
    raise SystemExit("legacy volume key must contain 64 bytes")
with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as connection:
    connection.connect("/run/tinfoil/volumes/data/control.sock")
    connection.sendall(b"\x01u" + key)
    if connection.recv(64) != b"ok":
        raise SystemExit("legacy volume unlock failed")
PY
```

Migrate by stopping application writes and copying the files into a fresh
Argon2id volume, preserving filesystem metadata. Verify the destination and
reopen it after a restart before retiring the old volume.

Legacy HKDF unlock support is available during a temporary migration window
and will be removed in a later cvmimage version.
