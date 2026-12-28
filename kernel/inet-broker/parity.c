// SPDX-License-Identifier: GPL-2.0
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <net/if.h>
#include <linux/netlink.h>
#include <linux/tcp.h>
#include <linux/filter.h>
#include <linux/landlock.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <linux/rtnetlink.h>
#include <poll.h>
#include <sched.h>
#include <fcntl.h>
#include <stddef.h>
#include <sys/un.h>
#include <sys/wait.h>
#include "inet_broker.h"
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <unistd.h>

#define REQUIRE(cond) do { if (!(cond)) { fprintf(stderr, "parity.c:%d: %s (errno %d: %s)\n", __LINE__, #cond, errno, strerror(errno)); return -1; } } while (0)

static struct sockaddr_in endpoint(uint32_t address, unsigned short port)
{
	return (struct sockaddr_in){ .sin_family = AF_INET,
		.sin_addr.s_addr = htonl(address), .sin_port = htons(port) };
}
static int name(int fd, int peer, struct sockaddr_in *out)
{
	socklen_t len = sizeof(*out);
	memset(out, 0, sizeof(*out));
	int rc = peer ? getpeername(fd, (void *)out, &len) :
			getsockname(fd, (void *)out, &len);
	return rc == 0 && len == sizeof(*out) && out->sin_family == AF_INET && out->sin_port;
}
static int same(struct sockaddr_in a, struct sockaddr_in b)
{
	return a.sin_family == b.sin_family && a.sin_port == b.sin_port &&
	       a.sin_addr.s_addr == b.sin_addr.s_addr;
}
static int ready(int fd)
{
	struct pollfd p = { .fd = fd, .events = POLLIN };
	return poll(&p, 1, 2000) == 1 && (p.revents & (POLLIN | POLLHUP));
}
static int local_stream(uint32_t bind_address)
{
	int listener = socket(AF_INET, SOCK_STREAM, 0), client = socket(AF_INET, SOCK_STREAM, 0);
	struct sockaddr_in bind_addr = endpoint(bind_address, 0), dest, source, peer, local;
	REQUIRE(listener >= 0 && client >= 0);
	REQUIRE(bind(listener, (void *)&bind_addr, sizeof(bind_addr)) == 0);
	REQUIRE(listen(listener, 4) == 0 && name(listener, 0, &dest));
	REQUIRE(dest.sin_addr.s_addr == bind_addr.sin_addr.s_addr);
	dest.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	REQUIRE(connect(client, (void *)&dest, sizeof(dest)) == 0);
	REQUIRE(name(client, 1, &peer) && same(peer, dest));
	REQUIRE(name(client, 0, &source) && source.sin_addr.s_addr == dest.sin_addr.s_addr);
	socklen_t len = sizeof(peer);
	REQUIRE(ready(listener));
	int accepted = accept4(listener, (void *)&peer, &len, SOCK_CLOEXEC);
	REQUIRE(accepted >= 0 && len == sizeof(peer) && same(peer, source));
	REQUIRE(name(accepted, 0, &local) && same(local, dest));
	REQUIRE(name(accepted, 1, &peer) && same(peer, source));
	REQUIRE(write(client, "x", 1) == 1 && shutdown(client, SHUT_WR) == 0);
	char c;
	REQUIRE(ready(accepted) && read(accepted, &c, 1) == 1 && c == 'x');
	REQUIRE(ready(accepted) && read(accepted, &c, 1) == 0);
	REQUIRE(write(accepted, "y", 1) == 1 && shutdown(accepted, SHUT_WR) == 0);
	REQUIRE(ready(client) && read(client, &c, 1) == 1 && c == 'y');
	REQUIRE(ready(client) && read(client, &c, 1) == 0);
	close(accepted); close(client); close(listener);
	return 0;
}
static int local_udp(uint32_t bind_address)
{
	int server = socket(AF_INET, SOCK_DGRAM, 0), client = socket(AF_INET, SOCK_DGRAM, 0);
	struct sockaddr_in dest = endpoint(bind_address, 0), peer, source, reply;
	socklen_t len = sizeof(peer);
	REQUIRE(server >= 0 && client >= 0);
	REQUIRE(bind(server, (void *)&dest, sizeof(dest)) == 0 && name(server, 0, &dest));
	dest.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	REQUIRE(connect(client, (void *)&dest, sizeof(dest)) == 0 && name(client, 0, &source));
	REQUIRE(name(client, 1, &peer) && same(peer, dest));
	REQUIRE(send(client, "", 0, 0) == 0);
	char buf[8];
	REQUIRE(ready(server) && recvfrom(server, buf, sizeof(buf), 0, (void *)&peer, &len) == 0);
	REQUIRE(len == sizeof(peer) && same(peer, source));
	REQUIRE(sendto(server, "udp", 3, 0, (void *)&peer, len) == 3);
	len = sizeof(reply);
	REQUIRE(ready(client) && recvfrom(client, buf, sizeof(buf), 0, (void *)&reply, &len) == 3);
	REQUIRE(!memcmp(buf, "udp", 3) && same(reply, dest));
	close(client); close(server);
	return 0;
}
static int interface_view(const char *ifname, uint32_t address)
{
	int fd = socket(AF_INET, SOCK_DGRAM, 0);
	struct ifreq ifr = {0};
	snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "%s", ifname);
	REQUIRE(fd >= 0 && ioctl(fd, SIOCGIFINDEX, &ifr) == 0);
	int index = ifr.ifr_ifindex;
	REQUIRE(index > 0 && ioctl(fd, SIOCGIFFLAGS, &ifr) == 0 && !!(ifr.ifr_flags & IFF_LOOPBACK) == !strcmp(ifname, "lo"));
	REQUIRE(ioctl(fd, SIOCGIFADDR, &ifr) == 0 &&
		((struct sockaddr_in *)&ifr.ifr_addr)->sin_addr.s_addr == htonl(address));
	close(fd);
	int nl = socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE);
	struct { struct nlmsghdr h; struct ifaddrmsg msg; } request = {
		.h = { .nlmsg_len = NLMSG_LENGTH(sizeof(struct ifaddrmsg)), .nlmsg_type = RTM_GETADDR,
		       .nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP, .nlmsg_seq = 10 },
		.msg = { .ifa_family = AF_INET }
	};
	REQUIRE(nl >= 0 && send(nl, &request, request.h.nlmsg_len, 0) == request.h.nlmsg_len);
	int found = 0, done = 0;
	while (!done) {
		char buf[8192] __attribute__((aligned(8)));
		REQUIRE(ready(nl));
		int n = recv(nl, buf, sizeof(buf), 0);
		REQUIRE(n > 0);
		for (struct nlmsghdr *h = (void *)buf; NLMSG_OK(h,n); h = NLMSG_NEXT(h,n)) {
			if (h->nlmsg_type == NLMSG_DONE) { done = 1; break; }
			REQUIRE(h->nlmsg_type == RTM_NEWADDR && h->nlmsg_len >= NLMSG_LENGTH(sizeof(struct ifaddrmsg)));
			struct ifaddrmsg *m = NLMSG_DATA(h);
			if (m->ifa_index != (unsigned)index || m->ifa_family != AF_INET)
				continue;
			int count = IFA_PAYLOAD(h);
			for (struct rtattr *a = IFA_RTA(m); RTA_OK(a, count); a = RTA_NEXT(a, count)) {
				uint32_t addr;
				if (a->rta_type == IFA_LOCAL && RTA_PAYLOAD(a) == sizeof(addr)) {
					memcpy(&addr, RTA_DATA(a), sizeof(addr));
					found |= addr == htonl(address);
				}
			}
		}
	}
	REQUIRE(found);
	close(nl);
	return 0;
}
int ib_parity(void)
{
	REQUIRE(local_stream(INADDR_LOOPBACK) == 0 && local_stream(INADDR_ANY) == 0);
	puts("PASS local TCP exact and wildcard accept, address tuples and half-close");
	REQUIRE(local_udp(INADDR_LOOPBACK) == 0 && local_udp(INADDR_ANY) == 0);
	puts("PASS local UDP exact and wildcard, zero-length datagram and reply source");
	REQUIRE(interface_view("lo", INADDR_LOOPBACK) == 0);
	puts("PASS matching loopback address and index in ioctl and route netlink views");
	return 0;
}
static socklen_t relay_name(struct sockaddr_un *un, const struct sockaddr_in *address)
{
	memset(un, 0, sizeof(*un));
	un->sun_family = AF_UNIX;
	memcpy(un->sun_path, "\0inet/", 6);
	if (address)
		snprintf(un->sun_path + 6, 13, "%08x%04x", ntohl(address->sin_addr.s_addr),
			 ntohs(address->sin_port));
	else
		memcpy(un->sun_path + 6, "gateway", 7);
	return offsetof(struct sockaddr_un, sun_path) + 18;
}
/* A relay's socket at the name of address, or at the gateway's for none. The reference
 * binds a privileged UNIX socket of its own; the broker's device binds the one it makes. */
static int relay_socket(int control, int type, const struct sockaddr_in *address)
{
	struct ib_bind at = { .type = type };
	struct sockaddr_un un;
	if (control >= 0) {
		if (address) {
			at.addr = address->sin_addr.s_addr;
			at.port = address->sin_port;
		}
		return ioctl(control, IB_SOCKET, &at);
	}
	int fd = socket(AF_UNIX, type | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
	if (fd >= 0 && bind(fd, (void *)&un, relay_name(&un, address)) != 0) {
		close(fd);
		return -1;
	}
	return fd;
}
static int separate_unix_names(int control, const struct sockaddr_un *gateway, socklen_t len)
{
	if (control < 0)
		return 0;
	/* An ordinary abstract socket can use the same name in the workload
	 * namespace. The independent relay namespace must not receive its data. */
	int server = socket(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK, 0);
	int client = socket(AF_UNIX, SOCK_DGRAM, 0);
	REQUIRE(server >= 0 && client >= 0);
	REQUIRE(bind(server, (const void *)gateway, len) == 0);
	REQUIRE(sendto(client, "u", 1, 0, (const void *)gateway, len) == 1);
	char c;
	REQUIRE(recv(server, &c, 1, 0) == 1 && c == 'u');
	close(client); close(server);
	puts("PASS public UNIX datagram name isolated from the private relay name");
	return 0;
}
static int gateway_udp(int control)
{
	struct sockaddr_un gateway, from, expected;
	struct sockaddr_in destination = endpoint(0xc0000209, 8053);
	struct sockaddr_in local = endpoint(0x0a070002, 0);
	socklen_t gl = relay_name(&gateway, NULL);
	int g = relay_socket(control, SOCK_DGRAM, NULL), client = socket(AF_INET, SOCK_DGRAM, 0);
	REQUIRE(g >= 0 && client >= 0);
	REQUIRE(separate_unix_names(control, &gateway, gl) == 0);
	REQUIRE(bind(client, (void *)&local, sizeof(local)) == 0 && name(client, 0, &local));
	REQUIRE(sendto(client, "q", 1, 0, (void *)&destination, sizeof(destination)) == 1);
	char bytes[16];
	socklen_t len = sizeof(from), el = relay_name(&expected, &local);
	REQUIRE(ready(g) && recvfrom(g, bytes, sizeof(bytes), 0, (void *)&from, &len) == 7);
	REQUIRE(!memcmp(bytes, &destination.sin_addr, 4) && !memcmp(bytes+4, &destination.sin_port, 2) && bytes[6] == 'q');
	REQUIRE(len == el && !memcmp(&from, &expected, len));
	int session_fd = relay_socket(control, SOCK_DGRAM, &destination);
	REQUIRE(session_fd >= 0);
	REQUIRE(sendto(session_fd, "r", 1, 0, (void *)&from, len) == 1);
	struct sockaddr_in reply;
	len = sizeof(reply);
	REQUIRE(ready(client) && recvfrom(client, bytes, sizeof(bytes), 0, (void *)&reply, &len) == 1);
	REQUIRE(bytes[0] == 'r' && len == sizeof(reply) && same(reply, destination));
	REQUIRE(sendto(client, "s", 1, 0, (void *)&destination, sizeof(destination)) == 1);
	REQUIRE(ready(session_fd) && recv(session_fd, bytes, sizeof(bytes), 0) == 1 && bytes[0] == 's');
	close(session_fd); close(client); close(g);
	puts("PASS UDP gateway header, explicit source tuple, session traffic and reply source");
	return 0;
}
static int gateway_stream(int control)
{
	struct sockaddr_un from, expected;
	struct sockaddr_in destination = endpoint(0xc0000209, 8443), local;
	int g = relay_socket(control, SOCK_STREAM, NULL);
	REQUIRE(g >= 0 && listen(g, 4) == 0);
	for (int pass = 0; pass < 2; ++pass) {
		char header[6], answer = pass ? 0 : ECONNREFUSED, c;
		int client = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0), error;
		struct pollfd writable = { .fd = client, .events = POLLOUT };
		socklen_t len = sizeof(from);
		REQUIRE(client >= 0 && connect(client, (void *)&destination, sizeof(destination)) == -1 && errno == EINPROGRESS);
		REQUIRE(ready(g));
		int relay = accept(g, (void *)&from, &len);
		REQUIRE(relay >= 0 && name(client, 0, &local));
		REQUIRE(len == relay_name(&expected, &local) && !memcmp(&from, &expected, len));
		REQUIRE(ready(relay) && read(relay, header, sizeof(header)) == sizeof(header));
		REQUIRE(!memcmp(header, &destination.sin_addr, 4) && !memcmp(header + 4, &destination.sin_port, 2));
		REQUIRE(poll(&writable, 1, 100) == 0 && write(relay, &answer, 1) == 1 && poll(&writable, 1, 2000) == 1);
		len = sizeof(error);
		REQUIRE(getsockopt(client, SOL_SOCKET, SO_ERROR, &error, &len) == 0 && error == answer);
		if (!answer) {
			REQUIRE(write(client, "o", 1) == 1 && ready(relay) && read(relay, &c, 1) == 1 && c == 'o');
			REQUIRE(write(relay, "i", 1) == 1 && ready(client) && read(client, &c, 1) == 1 && c == 'i');
		}
		close(relay); close(client);
	}
	close(g);
	puts("PASS TCP gateway takes the destination from a named source and its answer ends connect");
	return 0;
}
static int ingress_stream(int control)
{
	struct sockaddr_in local = endpoint(0x0a070002, 0), remote = endpoint(0xc000020a, 28410), peer;
	int listener = socket(AF_INET, SOCK_STREAM, 0), incoming = relay_socket(control, SOCK_STREAM, &remote);
	struct sockaddr_un un;
	REQUIRE(listener >= 0 && incoming >= 0 &&
		bind(listener, (void *)&local, sizeof(local)) == 0 && name(listener, 0, &local));
	REQUIRE(listen(listener, 4) == 0);
	socklen_t len = relay_name(&un, &local);
	REQUIRE(connect(incoming, (void *)&un, len) == 0);
	len = sizeof(peer);
	REQUIRE(ready(listener));
	int server = accept(listener, (void *)&peer, &len);
	REQUIRE(server >= 0 && len == sizeof(peer) && same(peer, remote));
	struct sockaddr_in reported;
	REQUIRE(name(server, 0, &reported) && same(reported, local));
	REQUIRE(name(server, 1, &reported) && same(reported, remote));
	char c;
	REQUIRE(write(incoming, "i", 1) == 1 && shutdown(incoming, SHUT_WR) == 0);
	REQUIRE(ready(server) && read(server, &c, 1) == 1 && c == 'i');
	REQUIRE(ready(server) && read(server, &c, 1) == 0);
	REQUIRE(write(server, "r", 1) == 1 && ready(incoming) && read(incoming, &c, 1) == 1 && c == 'r');
	close(server); close(incoming); close(listener);
	puts("PASS TCP ingress preserves the remote source, local destination and reply");
	return 0;
}
static int exact_before_wildcard(void)
{
	int wildcard = socket(AF_INET, SOCK_DGRAM, 0), exact = socket(AF_INET, SOCK_DGRAM, 0);
	int client = socket(AF_INET, SOCK_DGRAM, 0);
	struct sockaddr_in addr = endpoint(INADDR_ANY, 0);
	REQUIRE(wildcard >= 0 && exact >= 0 && client >= 0);
	REQUIRE(bind(wildcard, (void *)&addr, sizeof(addr)) == 0 && name(wildcard, 0, &addr));
	addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	REQUIRE(bind(exact, (void *)&addr, sizeof(addr)) == 0);
	REQUIRE(sendto(client, "e", 1, 0, (void *)&addr, sizeof(addr)) == 1);
	char c;
	REQUIRE(ready(exact) && recv(exact, &c, 1, 0) == 1 && c == 'e');
	addr.sin_addr.s_addr = htonl(0x0a070002);
	REQUIRE(sendto(client, "w", 1, 0, (void *)&addr, sizeof(addr)) == 1);
	REQUIRE(ready(wildcard) && recv(wildcard, &c, 1, 0) == 1 && c == 'w');
	close(client); close(exact); close(wildcard);
	puts("PASS exact UDP binding takes precedence over same-port wildcard fallback");
	return 0;
}
static int separate_listeners(void)
{
	int listener = socket(AF_INET, SOCK_STREAM, 0);
	struct sockaddr_in addr = endpoint(INADDR_LOOPBACK, 0);
	REQUIRE(listener >= 0 && bind(listener, (void *)&addr, sizeof(addr)) == 0);
	REQUIRE(listen(listener, 1) == 0 && name(listener, 0, &addr));
	pid_t child = fork();
	REQUIRE(child >= 0);
	if (!child) {
		close(listener);
		if (unshare(CLONE_NEWNET) != 0)
			_exit(1);
		int fd = socket(AF_INET, SOCK_STREAM, 0);
		if (fd < 0 || connect(fd, (void *)&addr, sizeof(addr)) == 0 || errno != ECONNREFUSED)
			_exit(2);
		close(fd);
		fd = socket(AF_INET, SOCK_STREAM, 0);
		_exit(fd < 0 || bind(fd, (void *)&addr, sizeof(addr)) != 0 || listen(fd, 1) != 0);
	}
	int status;
	REQUIRE(waitpid(child, &status, 0) == child && WIFEXITED(status) && !WEXITSTATUS(status));
	close(listener);
	puts("PASS another network namespace independently binds the same TCP address and port");
	return 0;
}
static int local_capacity(void)
{
	int fds[272];
	struct rlimit limit;
	REQUIRE(getrlimit(RLIMIT_NOFILE, &limit) == 0);
	if (limit.rlim_cur < 512) {
		limit.rlim_cur = 512;
		REQUIRE(setrlimit(RLIMIT_NOFILE, &limit) == 0);
	}
	for (size_t i = 0; i < sizeof(fds)/sizeof(fds[0]); ++i) {
		fds[i] = socket(AF_INET, SOCK_STREAM, 0);
		REQUIRE(fds[i] >= 0);
		if (i % 2 == 0) {
			struct sockaddr_in addr = endpoint(INADDR_LOOPBACK, 0);
			REQUIRE(bind(fds[i], (void *)&addr, sizeof(addr)) == 0 && listen(fds[i], 1) == 0);
		}
	}
	for (size_t i = 0; i < sizeof(fds)/sizeof(fds[0]); ++i)
		close(fds[i]);
	puts("PASS 272 simultaneous idle or listening sockets");
	return 0;
}
static int socket_options(void)
{
	int fd = socket(AF_INET, SOCK_STREAM, 0), one = 1;
	static const struct { int level, option; } accepted[] = {
		{IPPROTO_IP, IP_TOS}, {IPPROTO_IP, IP_TTL}, {IPPROTO_IP, IP_RECVERR},
		{IPPROTO_IP, IP_MTU_DISCOVER}, {IPPROTO_IP, IP_FREEBIND},
		{IPPROTO_IP, IP_BIND_ADDRESS_NO_PORT}, {IPPROTO_IP, IP_PKTINFO},
		{IPPROTO_TCP, TCP_NODELAY}, {IPPROTO_TCP, TCP_MAXSEG}, {IPPROTO_TCP, TCP_CORK},
		{IPPROTO_TCP, TCP_KEEPIDLE}, {IPPROTO_TCP, TCP_KEEPINTVL}, {IPPROTO_TCP, TCP_KEEPCNT},
		{IPPROTO_TCP, TCP_SYNCNT}, {IPPROTO_TCP, TCP_LINGER2}, {IPPROTO_TCP, TCP_DEFER_ACCEPT},
		{IPPROTO_TCP, TCP_WINDOW_CLAMP}, {IPPROTO_TCP, TCP_QUICKACK},
		{IPPROTO_TCP, TCP_USER_TIMEOUT}, {IPPROTO_TCP, TCP_FASTOPEN},
		{IPPROTO_TCP, TCP_FASTOPEN_CONNECT}, {IPPROTO_TCP, TCP_NOTSENT_LOWAT},
	};
	REQUIRE(fd >= 0);
	for (size_t i = 0; i < sizeof(accepted) / sizeof(accepted[0]); ++i)
		REQUIRE(setsockopt(fd, accepted[i].level, accepted[i].option, &one, sizeof(one)) == 0);
	REQUIRE(setsockopt(fd, IPPROTO_TCP, TCP_CONGESTION, "cubic", 5) == 0);
	int val = 0;
	REQUIRE(setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &val, sizeof(val)) == 0);
	socklen_t len = sizeof(val);
	REQUIRE(getsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &val, &len) == 0 && len == sizeof(val) && val == 1);
	struct tcp_info info;
	len = sizeof(info);
	REQUIRE(getsockopt(fd, IPPROTO_TCP, TCP_INFO, &info, &len) == -1 && errno == ENOPROTOOPT);
	REQUIRE(setsockopt(fd, IPPROTO_IP, IP_MULTICAST_LOOP, &one, sizeof(one)) == -1 && errno == ENOPROTOOPT);
	REQUIRE(setsockopt(fd, SOL_SOCKET, SO_PASSCRED, &one, sizeof(one)) == -1 && errno == EOPNOTSUPP);
	int off = 0;
	REQUIRE(setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &one, sizeof(one)) == -1 && errno == EOPNOTSUPP);
	REQUIRE(setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &off, sizeof(off)) == 0);
	struct sock_filter filter[] = { BPF_STMT(BPF_RET | BPF_K, 0) };
	struct sock_fprog program = { .len = 1, .filter = filter };
	REQUIRE(setsockopt(fd, SOL_SOCKET, SO_ATTACH_FILTER, &program, sizeof(program)) == -1 && errno == EOPNOTSUPP);
	close(fd);
	puts("PASS documented IP/TCP no-op options, NODELAY readback and unsupported option errors");
	return 0;
}
static int udp_contract(void)
{
	struct sockaddr_in dest = endpoint(INADDR_LOOPBACK, 0);
	int server = socket(AF_INET, SOCK_DGRAM, 0), client = socket(AF_INET, SOCK_DGRAM, 0);
	REQUIRE(server >= 0 && client >= 0 && bind(server, (void *)&dest, sizeof(dest)) == 0);
	REQUIRE(name(server, 0, &dest) && connect(client, (void *)&dest, sizeof(dest)) == 0);
	static char data[65508], received[65508];
	data[0] = 'a'; data[65506] = 'z';
	REQUIRE(send(client, data, 65507, 0) == 65507);
	REQUIRE(ready(server) && recv(server, received, sizeof(received), 0) == 65507);
	REQUIRE(!memcmp(data, received, 65507));
	REQUIRE(send(client, data, 65508, 0) == -1 && errno == EMSGSIZE);
	REQUIRE(send(client, data, 1, MSG_MORE) == -1 && errno == EOPNOTSUPP);
	close(server);
	REQUIRE(send(client, data, 1, 0) == 1);
	char c;
	REQUIRE(recv(client, &c, 1, MSG_DONTWAIT) == -1 && errno == ECONNREFUSED);
	REQUIRE(recv(client, &c, 1, MSG_DONTWAIT) == -1 && errno == EAGAIN);
	REQUIRE(send(client, data, 1, 0) == 1);
	int error = 0;
	socklen_t len = sizeof(error);
	REQUIRE(getsockopt(client, SOL_SOCKET, SO_ERROR, &error, &len) == 0 && error == ECONNREFUSED);
	REQUIRE(getsockopt(client, SOL_SOCKET, SO_ERROR, &error, &len) == 0 && error == 0);
	struct sockaddr_in disconnect = { .sin_family = AF_UNSPEC };
	REQUIRE(connect(client, (void *)&disconnect, sizeof(disconnect)) == 0);
	len = sizeof(dest);
	REQUIRE(getpeername(client, (void *)&dest, &len) == -1 && errno == ENOTCONN);
	REQUIRE(send(client, data, 1, 0) == -1 && errno == EDESTADDRREQ);
	close(client);
	puts("PASS UDP 65507-byte payload, unsupported flags, single-use refusal and AF_UNSPEC disconnect");
	return 0;
}
static int scoped_local(void)
{
	pid_t child = fork();
	REQUIRE(child >= 0);
	if (!child) {
		struct landlock_ruleset_attr rules = { .scoped = LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET };
		int fd = syscall(SYS_landlock_create_ruleset, &rules,
				 offsetof(struct landlock_ruleset_attr, scoped) + sizeof(rules.scoped), 0);
		if (fd < 0 || prctl(PR_SET_NO_NEW_PRIVS, 1L, 0L, 0L, 0L) ||
		    syscall(SYS_landlock_restrict_self, fd, 0)) {
			perror("enable Landlock abstract UNIX socket scope");
			_exit(1);
		}
		close(fd);
		_exit(local_stream(INADDR_LOOPBACK) || local_udp(INADDR_LOOPBACK));
	}
	int status;
	REQUIRE(waitpid(child, &status, 0) == child && WIFEXITED(status) && !WEXITSTATUS(status));
	puts("PASS local TCP and UDP endpoints created together inside an active Landlock scope");
	return 0;
}
int ib_guest_parity(int control)
{
	REQUIRE(socket_options() == 0 && udp_contract() == 0 && scoped_local() == 0);
	REQUIRE(interface_view("eth0", 0x0a070002) == 0);
	int fd = socket(AF_INET, SOCK_DGRAM, 0);
	struct ifreq ifr = { .ifr_name = "eth0" };
	REQUIRE(fd >= 0 && ioctl(fd, SIOCGIFFLAGS, &ifr) == 0);
	pid_t child = fork();
	REQUIRE(child >= 0);
	if (!child) {
		if (setgid(65534) || setuid(65534))
			_exit(2);
		_exit(ioctl(fd, SIOCSIFFLAGS, &ifr) == -1 && errno == EPERM ? 0 : 3);
	}
	int status;
	REQUIRE(waitpid(child, &status, 0) == child && WIFEXITED(status) && !WEXITSTATUS(status));
	close(fd);
	puts("PASS eth0 ioctl/netlink namespace address and unprivileged mutation denial");
	REQUIRE(local_capacity() == 0 && exact_before_wildcard() == 0 && separate_listeners() == 0);
	REQUIRE(gateway_udp(control) == 0 && gateway_stream(control) == 0 && ingress_stream(control) == 0);
	return 0;
}
