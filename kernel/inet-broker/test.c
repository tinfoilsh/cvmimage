#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/capability.h>
#include <stddef.h>
#include <sys/syscall.h>
#include <linux/reboot.h>
#include <sched.h>
#include <poll.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/reboot.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>
#include "inet_broker.h"

int ib_parity(void);
int ib_guest_parity(int control);

static bool init;
static void finish(int status)
{
	puts(status ? "INET-BROKER FAIL" : "INET-BROKER PASS");
	fflush(NULL);
	if (init)
		reboot(RB_POWER_OFF);
	exit(status);
}
#define CHECK(expr) do { if (!(expr)) { fprintf(stderr, "%s:%d: %s (errno %d: %s)\n", __FILE__, __LINE__, #expr, errno, strerror(errno)); finish(1); } } while (0)

static int readiness(int fd, short events, int timeout)
{
	struct pollfd p = { .fd = fd, .events = events };
	int n = poll(&p, 1, timeout);
	CHECK(n >= 0);
	return p.revents;
}
static int sockerr(int fd)
{
	int error;
	socklen_t len = sizeof(error);
	CHECK(getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &len) == 0);
	return error;
}
static struct sockaddr_in target(unsigned short port)
{
	return (struct sockaddr_in){ .sin_family = AF_INET, .sin_port = htons(port),
		.sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
}
static int stream(void)
{
	int fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
	CHECK(fd >= 0);
	return fd;
}
static void exchange(int client, int peer)
{
	char buf[8];
	CHECK(write(client, "request", 7) == 7);
	CHECK(shutdown(client, SHUT_WR) == 0);
	for (int i = 0; i < 7; ++i) {
		CHECK(readiness(peer, POLLIN, 2000));
		CHECK(read(peer, buf+i, 1) == 1);
	}
	CHECK(!memcmp(buf, "request", 7));
	CHECK(readiness(peer, POLLIN, 2000));
	CHECK(read(peer, buf, 1) == 0);
	CHECK(write(peer, "R", 1) == 1);
	CHECK(shutdown(peer, SHUT_WR) == 0);
	CHECK(readiness(client, POLLIN, 2000));
	CHECK(read(client, buf, 1) == 1 && buf[0] == 'R');
	CHECK(readiness(client, POLLIN, 2000));
	CHECK(read(client, buf, 1) == 0);
}
static int watch(int fd)
{
	int ep = epoll_create1(EPOLL_CLOEXEC);
	struct epoll_event ev = { .events = EPOLLOUT | EPOLLET, .data.u32 = 7 };
	CHECK(ep >= 0 && epoll_ctl(ep, EPOLL_CTL_ADD, fd, &ev) == 0);
	CHECK(epoll_wait(ep, &ev, 1, 0) >= 0);
	return ep;
}
static void edge(int ep)
{
	struct epoll_event ev;
	CHECK(epoll_wait(ep, &ev, 1, 3000) == 1 && ev.data.u32 == 7 &&
	      (ev.events & (EPOLLOUT | EPOLLERR)));
}
static void start(int fd, struct sockaddr_in *a)
{
	CHECK(connect(fd, (void *)a, sizeof(*a)) == -1 && errno == EINPROGRESS);
}
static void native(void)
{
	struct sockaddr_in addr = target(0);
	socklen_t len = sizeof(addr);
	int server = stream(), client = stream(), alias = dup(client);
	CHECK(alias >= 0 && bind(server, (void *)&addr, len) == 0);
	CHECK(getsockname(server, (void *)&addr, &len) == 0 && listen(server, 4) == 0);
	int ep = watch(alias);
	start(client, &addr);
	edge(ep);
	CHECK(sockerr(alias) == 0);
	int peer = accept(server, NULL, NULL);
	CHECK(peer >= 0);
	exchange(client, peer);
	close(peer); close(ep); close(alias); close(client);
	close(server);
	client = stream(); ep = watch(client);
	start(client, &addr);
	edge(ep);
	CHECK(sockerr(client) == ECONNREFUSED && sockerr(client) == 0);
	close(ep); close(client);
	puts("PASS native loopback connect, dup epoll, refusal, stream and half-close");
}
static void configure_address(const char *address)
{
	int fd = open("/proc/sys/net/unix/inet_address", O_WRONLY);
	CHECK(fd >= 0 && write(fd, address, strlen(address)) == (ssize_t)strlen(address));
	close(fd);
}
static void unregistered(void)
{
	struct sockaddr_in remote = target(80);
	CHECK(inet_pton(AF_INET, "192.0.2.1", &remote.sin_addr) == 1);
	int fd = stream();
	CHECK(connect(fd, (void *)&remote, sizeof(remote)) == -1 && errno == ENETUNREACH);
	close(fd);
}
static int gateway(int control)
{
	struct ib_bind at = { .type = SOCK_STREAM };
	int fd = ioctl(control, IB_SOCKET, &at);
	CHECK(fd >= 0 && listen(fd, 1) == 0);
	return fd;
}
static void namespaces(int control)
{
	struct sockaddr_in remote = target(80);
	CHECK(inet_pton(AF_INET, "192.0.2.1", &remote.sin_addr) == 1);
	int first = gateway(control);
	int saved = open("/proc/self/ns/net", O_RDONLY | O_CLOEXEC);
	CHECK(saved >= 0 && unshare(CLONE_NEWNET) == 0);
	configure_address("10.7.0.3");
	unregistered();
	int isolated = open("/dev/inet-broker", O_RDWR | O_CLOEXEC);
	CHECK(isolated >= 0);
	int second = gateway(isolated), client = stream();
	start(client, &remote);
	CHECK(readiness(second, POLLIN, 2000) & POLLIN && !readiness(first, POLLIN, 0));
	close(client); close(second); close(isolated); close(first);
	CHECK(setns(saved, CLONE_NEWNET) == 0);
	close(saved);
	puts("PASS a second namespace has no gateway until its own and none of the first one's");
}
static void registration(void)
{
	pid_t child = fork();
	CHECK(child >= 0);
	if (!child) {
		struct __user_cap_header_struct h = { .version = _LINUX_CAPABILITY_VERSION_3 };
		struct __user_cap_data_struct d[_LINUX_CAPABILITY_U32S_3];
		if (syscall(SYS_capget, &h, d) != 0)
			_exit(1);
		d[CAP_TO_INDEX(CAP_SYS_ADMIN)].effective &= ~CAP_TO_MASK(CAP_SYS_ADMIN);
		if (syscall(SYS_capset, &h, d) != 0 || access("/dev/inet-broker", R_OK | W_OK) != 0)
			_exit(2);
		int fd = open("/dev/inet-broker", O_RDWR | O_NONBLOCK);
		_exit(fd == -1 && errno == EPERM ? 0 : 3);
	}
	int status;
	CHECK(waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 0);
	puts("PASS opening the device needs CAP_SYS_ADMIN");
}
/* What is bound at a loopback address takes nothing from a relay's socket, and nothing of it reaches the reader's buffer. */
static void loopback(int control)
{
	struct sockaddr_in lo = target(0), from;
	struct sockaddr_un name = { .sun_family = AF_UNIX };
	socklen_t len = sizeof(lo), named = offsetof(struct sockaddr_un, sun_path) + 18;
	char buf[8];
	for (int type = SOCK_STREAM; type <= SOCK_DGRAM; type++) {
		struct ib_bind at = { .type = type, .addr = inet_addr("192.0.2.9"), .port = htons(4000 + type) };
		int local = socket(AF_INET, type | SOCK_NONBLOCK, 0), relay = ioctl(control, IB_SOCKET, &at);
		lo.sin_port = 0;
		CHECK(local >= 0 && relay >= 0 && bind(local, (void *)&lo, sizeof(lo)) == 0);
		CHECK(getsockname(local, (void *)&lo, &len) == 0 && (type == SOCK_DGRAM || listen(local, 4) == 0));
		snprintf(name.sun_path, sizeof(name.sun_path), "%cinet/7f000001%04x", 0, ntohs(lo.sin_port));
		if (type == SOCK_STREAM) {
			CHECK(connect(relay, (void *)&name, named) == 0 && readiness(local, POLLIN, 2000));
			CHECK(accept(local, NULL, NULL) == -1 && errno == ECONNABORTED);
		} else {
			memset(buf, '.', sizeof(buf));
			CHECK(sendto(relay, "RELAY", 5, 0, (void *)&name, named) == 5 && readiness(local, POLLIN, 2000));
			CHECK(recv(local, buf, sizeof(buf), 0) == -1 && errno == EAGAIN && !memchr(buf, 'R', sizeof(buf)));
			int own = socket(AF_INET, SOCK_DGRAM, 0);
			CHECK(sendto(own, "own", 3, 0, (void *)&lo, sizeof(lo)) == 3 && readiness(local, POLLIN, 2000));
			len = sizeof(from);
			CHECK(recvfrom(local, buf, sizeof(buf), 0, (void *)&from, &len) == 3 && from.sin_addr.s_addr == htonl(INADDR_LOOPBACK));
			close(own);
		}
		close(relay); close(local);
	}
	puts("PASS a socket at a loopback address takes nothing from a relay's socket");
}
static void broker(void)
{
	registration();
	configure_address("10.7.0.2");
	unregistered();
	CHECK(ib_parity() == 0);
	int control = open("/dev/inet-broker", O_RDWR | O_CLOEXEC);
	CHECK(control >= 0);
	CHECK(ib_guest_parity(control) == 0);
	CHECK(socket(AF_INET, SOCK_RAW, IPPROTO_RAW) == -1 && errno == ESOCKTNOSUPPORT);
	struct ib_bind at = { .type = SOCK_SEQPACKET };
	CHECK(ioctl(control, IB_SOCKET, &at) == -1 && errno == EINVAL);
	CHECK(ioctl(control, IB_SOCKET + 1, &at) == -1 && errno == ENOTTY);
	at = (struct ib_bind){ .type = SOCK_STREAM, .addr = htonl(INADDR_LOOPBACK), .port = htons(4444) };
	CHECK(ioctl(control, IB_SOCKET, &at) == -1 && errno == EADDRNOTAVAIL);
	at.addr = inet_addr("10.7.0.2");
	CHECK(ioctl(control, IB_SOCKET, &at) == -1 && errno == EADDRNOTAVAIL);
	puts("PASS raw sockets, other socket types, other requests and a relay socket at a local name refused");
	loopback(control);
	namespaces(control);
	close(control);
}
static void go_integration(void)
{
	pid_t child = fork();
	CHECK(child >= 0);
	if (!child) {
		init = false;
		CHECK(setenv("TINFOIL_INET_BROKER_TEST", "1", 1) == 0);
		execl("/usr/bin/egress.test", "egress.test", "-test.v",
		      "-test.run=^TestBrokerIntegration$", (char *)NULL);
		_exit(127);
	}
	int status;
	CHECK(waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 0);
	puts("PASS Go relay integration binary");
}
static bool reference_mode(void)
{
	FILE *cmd = fopen("/proc/cmdline", "r");
	char line[4096];
	bool reference = false;
	if (cmd && fgets(line, sizeof(line), cmd)) {
		for (char *arg = strtok(line, " \t\n"); arg; arg = strtok(NULL, " \t\n"))
			reference |= !strcmp(arg, "ib.reference=1");
	}
	if (cmd)
		fclose(cmd);
	return reference;
}
static void platform_log(void)
{
	int fd = open("/dev/kmsg", O_RDONLY | O_NONBLOCK);
	if (fd < 0)
		return;
	char line[8192];
	ssize_t size;
	while ((size = read(fd, line, sizeof(line) - 1)) > 0) {
		line[size] = 0;
		if (strstr(line, "Memory Encryption Features active") ||
		    strstr(line, "tdx: Guest detected") || strstr(line, "Guest detected: TDX"))
			printf("platform: %s", line);
	}
	close(fd);
}
int main(int argc, char **argv)
{
	init = getpid() == 1;
	if (init) {
		mkdir("/dev", 0755); mkdir("/proc", 0555);
		mount("devtmpfs", "/dev", "devtmpfs", 0, NULL);
		int tty = open("/dev/console", O_RDWR);
		if (tty >= 0) {
			dup2(tty, 0); dup2(tty, 1); dup2(tty, 2);
			if (tty > 2) close(tty);
		}
		CHECK(mount("proc", "/proc", "proc", 0, NULL) == 0 || errno == EBUSY);
	}
	setbuf(stdout, NULL);
	signal(SIGPIPE, SIG_IGN);
	if (init)
		platform_log();
	if (argc == 2 && !strcmp(argv[1], "--native")) {
		native();
		CHECK(ib_parity() == 0);
	} else if (argc == 2 && !strcmp(argv[1], "--parity"))
		CHECK(ib_parity() == 0);
	else if ((init && reference_mode()) || (argc == 2 && !strcmp(argv[1], "--reference"))) {
		configure_address("10.7.0.2");
		CHECK(ib_parity() == 0 && ib_guest_parity(-1) == 0);
	} else {
		broker();
		if (init)
			go_integration();
	}
	finish(0);
}
