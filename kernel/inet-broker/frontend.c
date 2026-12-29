// SPDX-License-Identifier: GPL-2.0
/* AF_INET sockets on a kernel without an IP stack: each owns an af_unix socket in the namespace control.c keeps for its own. */

#include <asm/ioctls.h>
#include <linux/cred.h>
#include <linux/file.h>
#include <linux/hex.h>
#include <linux/if.h>
#include <linux/in.h>
#include <linux/net.h>
#include <linux/random.h>
#include <linux/sched/signal.h>
#include <linux/sockios.h>
#include <linux/un.h>
#include <net/net_namespace.h>
#include <net/sock.h>
#include <net/tcp_states.h>
#include <uapi/linux/tcp.h>

#include "broker.h"
#include "netview.h"

#define UNIX_INET_TAG		"\0inet/"
#define UNIX_INET_PORT_MIN	32768
#define UNIX_INET_PORT_MAX	60999
/* What a UDP datagram carries over IPv4: 65535 bytes less the IP and UDP headers. */
#define UNIX_INET_DGRAM_MAX	65507
/* A listener holds connects past its backlog, as many again, as TCP's request queue would. */
#define UNIX_INET_HELD		2

/* What a stream is doing, in sk_state under its lock; a datagram socket stays CLOSED. The numbers are TCP's: the socket layer puts the first there when it makes a socket and reads the second for SO_ACCEPTCONN. */
enum {
	/* Not connected: a new socket, or one whose af_unix socket could not connect. */
	UNIX_INET_CLOSED	= TCP_CLOSE,
	UNIX_INET_LISTENING	= TCP_LISTEN,
	/* Its af_unix socket is connecting, which may wait and so is done outside the lock; then CONNECTED for a destination in the namespace, ASKED for one beyond it, or CLOSED. */
	UNIX_INET_REACHING	= TCP_SYN_RECV,
	/* The gateway has the six bytes of where the stream is for and has yet to answer; then CONNECTED or REFUSED. */
	UNIX_INET_ASKED		= TCP_SYN_SENT,
	UNIX_INET_CONNECTED	= TCP_ESTABLISHED,
	/* The gateway said no, went away without an answer, or did not take the six bytes; the socket stays so. */
	UNIX_INET_REFUSED	= TCP_CLOSE_WAIT,
};

/* An address and port: also the six bytes ahead of what goes to a gateway. */
struct unix_inet_end {
	__be32	addr;
	__be16	port;
} __packed;

/* A socket's af_unix name: the tag, then its end in hex or the word a gateway is bound at. */
struct unix_inet_name {
	__kernel_sa_family_t	family;
	char			tag[sizeof(UNIX_INET_TAG) - 1];
	char			end[2 * sizeof(struct unix_inet_end)];
} __packed;

struct unix_inet_sock {
	struct sock		sk;
	/* Set before the socket can be reached and never replaced. */
	struct socket		*in;
	struct unix_inet_end	local, peer;
	/* IP_PKTINFO: a datagram receive also says where the datagram was for. */
	bool			pktinfo;
	/* Set once, under the lock, by a bind that shares its port; the group outlives every socket that points at it. */
	struct unix_inet_group	*group;
};

/* An address and port that sockets of one user share by SO_REUSEPORT: all of them drive the af_unix socket of the first to bind there. Under unix_inet_groups_lock, but for file, which never changes. */
struct unix_inet_group {
	struct list_head	list;
	struct file		*file;
	struct unix_inet_end	at;
	kuid_t			uid;
	unsigned int		members;
	/* One of them connected or shut down alone, so no other joins. */
	bool			closed;
};

static LIST_HEAD(unix_inet_groups);
static DEFINE_MUTEX(unix_inet_groups_lock);

static const struct proto_ops unix_inet_stream_ops, unix_inet_dgram_ops;

static struct proto unix_inet_proto = {
	.name		= "INET",
	.owner		= THIS_MODULE,
	.obj_size	= sizeof(struct unix_inet_sock),
};

static struct unix_inet_sock *unix_inet(const struct sock *sk)
{
	return container_of(sk, struct unix_inet_sock, sk);
}

/* The af_unix socket sk listens, accepts and exchanges datagrams on: its own, or its group's. */
static struct socket *unix_inet_in(const struct sock *sk)
{
	const struct unix_inet_group *group = READ_ONCE(unix_inet(sk)->group);

	return group ? sock_from_file(group->file) : unix_inet(sk)->in;
}

/* Whether no other socket drives sk's own af_unix socket, nor will: a connect and a shutdown act on that socket alone. */
static bool unix_inet_alone(const struct sock *sk)
{
	struct unix_inet_group *group = READ_ONCE(unix_inet(sk)->group);
	bool alone = true;

	if (group) {
		mutex_lock(&unix_inet_groups_lock);
		alone = group->members == 1 && sock_from_file(group->file) == unix_inet(sk)->in;
		group->closed |= alone;
		mutex_unlock(&unix_inet_groups_lock);
	}
	return alone;
}

static bool unix_inet_local(const struct net *net, __be32 addr)
{
	return ipv4_is_loopback(addr) || (addr && addr == netns_ipv4_address(net));
}

/* An address a socket of net's own may be bound at: none in particular, a loopback one or the namespace's. A relay's socket is bound at no such address. */
static bool unix_inet_own(const struct net *net, __be32 addr)
{
	return !addr || unix_inet_local(net, addr);
}

static void unix_inet_mkname(struct unix_inet_name *name, bool gateway, __be32 addr, __be16 port)
{
	struct unix_inet_end end = { addr, port };

	*name = (struct unix_inet_name){ .family = AF_UNIX, .end = "gateway" };
	memcpy(name->tag, UNIX_INET_TAG, sizeof(name->tag));
	if (!gateway)
		bin2hex(name->end, &end, sizeof(end));
}

/* The end a name of len bytes stands for; any other name, a gateway's among them, is none, and so is one at port 0, where no socket is bound. */
static bool unix_inet_parse(const struct sockaddr_storage *from, int len, struct unix_inet_end *end)
{
	const struct unix_inet_name *name = (const struct unix_inet_name *)from;

	if (len == sizeof(*name) && !memcmp(name->tag, UNIX_INET_TAG, sizeof(name->tag)) &&
	    !hex2bin((u8 *)end, name->end, sizeof(*end)) && end->port)
		return true;
	*end = (struct unix_inet_end){};
	return false;
}

/* Whether a socket bound at local takes a connection or a datagram from the socket named so: from none without a name of this family, whose source would be anyone's to state, and at a loopback address only from the namespace's own. The end that name stands for, or none. */
static bool unix_inet_takes(const struct net *net, const struct unix_inet_end *local,
			    const struct sockaddr_storage *from, int len, struct unix_inet_end *end)
{
	if (unix_inet_parse(from, len, end) &&
	    (!ipv4_is_loopback(local->addr) || unix_inet_own(net, end->addr)))
		return true;
	*end = (struct unix_inet_end){};
	return false;
}

static int unix_inet_sockaddr(struct sockaddr *uaddr, const struct unix_inet_end *end)
{
	DECLARE_SOCKADDR(struct sockaddr_in *, sin, uaddr);

	*sin = (struct sockaddr_in){
		.sin_family = AF_INET,
		.sin_port = end->port,
		.sin_addr.s_addr = end->addr,
	};
	return sizeof(*sin);
}

static int unix_inet_dst(const void *uaddr, int len, struct unix_inet_end *to)
{
	const struct sockaddr_in *sin = uaddr;

	if (len < sizeof(*sin) || sin->sin_family != AF_INET)
		return len < sizeof(*sin) ? -EINVAL : -EAFNOSUPPORT;
	to->addr = sin->sin_addr.s_addr ?: htonl(INADDR_LOOPBACK);
	to->port = sin->sin_port;
	return 0;
}

/* Makes sock a socket of this family in net around in, which stays the caller's on failure. */
static int unix_inet_wrap(struct net *net, struct socket *sock, struct socket *in)
{
	struct sock *sk;

	/* What every inner must be: in net's transport namespace, with a file, taking no descriptors. */
	if (WARN_ON_ONCE(!ib_inner(net, in) || !in->file || in->sk->sk_scm_rights))
		return -EIO;
	sk = sk_alloc(net, AF_UNSPEC, GFP_KERNEL, &unix_inet_proto, 0);
	if (!sk)
		return -ENOMEM;
	sock_init_data(sock, sk);
	sock->ops = sock->type == SOCK_STREAM ? &unix_inet_stream_ops : &unix_inet_dgram_ops;
	set_bit(SOCK_CUSTOM_SOCKOPT, &sock->flags);
	unix_inet(sk)->in = in;
	return 0;
}

/* Ends a bind that may share its port, with the groups' lock held: o's own af_unix socket took the name and is its group's from now, or a group of o's user and kind holds the name and o joins it. */
static int unix_inet_share(struct unix_inet_sock *o, struct unix_inet_group *group,
			   const struct unix_inet_end *at, int err)
{
	struct unix_inet_group *held;

	if (!err) {
		*group = (struct unix_inet_group){ .file = get_file(o->in->file), .at = *at,
						   .uid = sk_uid(&o->sk), .members = 1 };
		list_add(&group->list, &unix_inet_groups);
	} else {
		kfree(group);
		group = NULL;
		/* What already waits on o's own af_unix socket would never be woken by the group's, so o does not join. */
		list_for_each_entry(held, &unix_inet_groups, list) {
			if (err != -EADDRINUSE || wq_has_sleeper(&o->in->wq.wait) ||
			    held->closed || held->at.addr != at->addr ||
			    held->at.port != at->port || !uid_eq(held->uid, sk_uid(&o->sk)) ||
			    sock_from_file(held->file)->type != o->sk.sk_type ||
			    !ib_inner(sock_net(&o->sk), sock_from_file(held->file)))
				continue;
			held->members++;
			group = held;
			err = 0;
			break;
		}
	}
	WRITE_ONCE(o->group, group);
	mutex_unlock(&unix_inet_groups_lock);
	return err;
}

/* Binds an unbound socket at addr, which is none in particular, a loopback one or its namespace's, and port, or at a port drawn for it; the caller holds its lock. */
static int unix_inet_bind_name(struct unix_inet_sock *o, __be32 addr, __be16 port)
{
	u32 range = UNIX_INET_PORT_MAX - UNIX_INET_PORT_MIN + 1;
	u32 first = get_random_u32_below(range), i;
	struct unix_inet_end end = { addr, port };
	struct unix_inet_group *group = NULL;
	struct unix_inet_name name;
	int err;

	sock_owned_by_me(&o->sk);
	if (!unix_inet_own(sock_net(&o->sk), addr))
		return -EADDRNOTAVAIL;
	/* Only a port that was asked for is shared. */
	if (port && o->sk.sk_reuseport) {
		group = kzalloc(sizeof(*group), GFP_KERNEL_ACCOUNT);
		if (!group)
			return -ENOMEM;
		mutex_lock(&unix_inet_groups_lock);
	}
	for (i = 0; i < range; i++) {
		if (!port)
			end.port = htons(UNIX_INET_PORT_MIN + (first + i) % range);
		unix_inet_mkname(&name, false, end.addr, end.port);
		err = kernel_bind(o->in, (struct sockaddr_unsized *)&name, sizeof(name));
		if (port || err != -EADDRINUSE)
			break;
		cond_resched();
	}
	if (group)
		err = unix_inet_share(o, group, &end, err);
	if (!err)
		o->local = end;
	return err;
}

static int unix_inet_autobind(struct unix_inet_sock *o, __be32 addr)
{
	return o->local.port ? 0 : unix_inet_bind_name(o, addr, 0);
}

/* Binds a relay's socket: at the gateway for no address, else at an address and port that none of net's own sockets could be bound at, which only holds once net has its address. */
int ib_bind(struct net *net, struct socket *in, __be32 addr, __be16 port)
{
	struct unix_inet_name name;

	if (!addr != !port)
		return -EINVAL;
	if (addr && (!netns_ipv4_address(net) || unix_inet_own(net, addr)))
		return -EADDRNOTAVAIL;
	unix_inet_mkname(&name, !addr, addr, port);
	return kernel_bind(in, (struct sockaddr_unsized *)&name, sizeof(name));
}

static int unix_inet_bind(struct socket *sock, struct sockaddr_unsized *uaddr, int len)
{
	const struct sockaddr_in *sin = (const struct sockaddr_in *)uaddr;
	struct sock *sk = sock->sk;
	struct unix_inet_sock *o = unix_inet(sk);
	int err = -EINVAL;

	if (len < sizeof(*sin) || sin->sin_family != AF_INET)
		return len < sizeof(*sin) ? -EINVAL : -EAFNOSUPPORT;
	lock_sock(sk);
	if (!o->local.port && sk->sk_state == UNIX_INET_CLOSED)
		err = unix_inet_bind_name(o, sin->sin_addr.s_addr, sin->sin_port);
	release_sock(sk);
	return err;
}

/* Connects in to the gateway, or to the listener at to or at its port and no address in particular, as the kernel: the caller's Landlock scope for abstract af_unix sockets is about its own, and its TCP rules were asked at the outer. */
static int unix_inet_reach(struct socket *in, bool gateway, const struct unix_inet_end *to, int flags)
{
	struct unix_inet_name name;
	int err;

	unix_inet_mkname(&name, gateway, to->addr, to->port);
	scoped_with_kernel_creds()
		err = kernel_connect(in, (struct sockaddr_unsized *)&name, sizeof(name), flags);
	/* No gateway is bound, so nothing beyond the namespace is there. */
	if (err == -ECONNREFUSED && gateway)
		return -ENETUNREACH;
	if (err == -ECONNREFUSED) {
		unix_inet_mkname(&name, false, 0, to->port);
		scoped_with_kernel_creds()
			err = kernel_connect(in, (struct sockaddr_unsized *)&name, sizeof(name), flags);
	}
	/* What af_unix tells a socket that does not wait about a listener with no room. */
	if (err == -EAGAIN)
		return -ECONNREFUSED;
	return err;
}

/* What a gateway may give as the reason a connect failed; any other answer but 0 is a refusal. */
static u8 unix_inet_reason(u8 answer)
{
	switch (answer) {
	case ENETUNREACH:
	case EHOSTUNREACH:
	case ETIMEDOUT:
		return answer;
	}
	return ECONNREFUSED;
}

/* Takes the gateway's answer to a connect, the first byte on the stream, if it has come; the state then. */
static u8 unix_inet_answer(struct sock *sk)
{
	struct msghdr msg = {};
	u8 answer, state;
	struct kvec vec = { &answer, sizeof(answer) };
	int n = -EAGAIN;

	if (READ_ONCE(sk->sk_state) != UNIX_INET_ASKED)
		return READ_ONCE(sk->sk_state);
	lock_sock(sk);
	if (sk->sk_state == UNIX_INET_ASKED)
		n = kernel_recvmsg(unix_inet(sk)->in, &msg, &vec, 1, sizeof(answer), MSG_DONTWAIT);
	if (n != -EAGAIN) {
		/* A gateway that went away without an answer refused. */
		if (n != sizeof(answer))
			answer = ECONNREFUSED;
		if (answer) {
			WRITE_ONCE(sk->sk_err, unix_inet_reason(answer));
			WRITE_ONCE(sk->sk_state, UNIX_INET_REFUSED);
		} else {
			WRITE_ONCE(sk->sk_state, UNIX_INET_CONNECTED);
		}
		WRITE_ONCE(unix_inet(sk)->in->sk->sk_data_ready, sock_def_readable);
	}
	state = sk->sk_state;
	release_sock(sk);
	return state;
}

/* 0 once a stream is connected, waiting up to timeo for the gateway's answer; busy while it is still to come. */
static int unix_inet_ready(struct sock *sk, long timeo, int busy)
{
	struct sock *in = unix_inet(sk)->in->sk;
	DEFINE_WAIT_FUNC(wait, woken_wake_function);
	u8 state;
	int err;

	add_wait_queue(sk_sleep(in), &wait);
	while ((state = unix_inet_answer(sk)) == UNIX_INET_ASKED && timeo && !signal_pending(current))
		timeo = wait_woken(&wait, TASK_INTERRUPTIBLE, timeo);
	remove_wait_queue(sk_sleep(in), &wait);
	switch (state) {
	case UNIX_INET_CONNECTED:
		return 0;
	case UNIX_INET_ASKED:
		/* The wait ran out, or there was none to make; else a signal ended it. */
		if (!timeo)
			return busy;
		return sock_intr_errno(timeo);
	case UNIX_INET_REFUSED:
		/* The first call to ask takes the gateway's errno; -EPIPE is for those after it. */
		err = sock_error(sk);
		if (err)
			return err;
		return -EPIPE;
	default:
		return -ENOTCONN;
	}
}

static int unix_inet_stream_connect(struct socket *sock, struct sockaddr_unsized *uaddr,
				    int len, int flags)
{
	struct sock *sk = sock->sk;
	struct unix_inet_sock *o = unix_inet(sk);
	struct net *net = sock_net(sk);
	struct msghdr msg = { .msg_flags = MSG_DONTWAIT | MSG_NOSIGNAL };
	long timeo = sock_sndtimeo(sk, flags & O_NONBLOCK);
	__be32 own = netns_ipv4_address(net), src;
	struct unix_inet_end to;
	struct kvec vec = { &to, sizeof(to) };
	/* What a connect returns while the answer is still to come: EINPROGRESS for the one that asked, this for any after. */
	int err, busy = -EALREADY;
	bool local, reach = false;

	err = unix_inet_dst(uaddr, len, &to);
	if (err)
		return err;
	local = unix_inet_local(net, to.addr);
	lock_sock(sk);
	switch (sk->sk_state) {
	case UNIX_INET_CLOSED:
		if (o->local.addr)
			src = o->local.addr;
		else if (ipv4_is_loopback(to.addr))
			src = htonl(INADDR_LOOPBACK);
		else
			src = own;
		/* Nothing beyond the namespace is reached from a loopback address, or from any but the namespace's own. */
		if (!unix_inet_alone(sk))
			err = -EADDRNOTAVAIL;
		else if (!local && ipv4_is_loopback(src))
			err = -EINVAL;
		else if (!local && (!own || src != own))
			err = -ENETUNREACH;
		else
			err = unix_inet_autobind(o, src);
		if (!err) {
			WRITE_ONCE(sk->sk_state, UNIX_INET_REACHING);
			reach = true;
		}
		break;
	case UNIX_INET_REACHING:
		err = -EALREADY;
		break;
	default:
		/* Only a connect that returned before its answer may be made again. */
		if (READ_ONCE(sock->state) != SS_CONNECTING)
			err = -EISCONN;
	}
	release_sock(sk);
	if (reach) {
		err = unix_inet_reach(o->in, !local, &to, flags & O_NONBLOCK);
		lock_sock(sk);
		if (err) {
			WRITE_ONCE(sk->sk_state, UNIX_INET_CLOSED);
		} else if (local) {
			WRITE_ONCE(sk->sk_state, UNIX_INET_CONNECTED);
		} else {
			/* The answer comes as data, which wakes only who waits to read: wake who waits to write too. */
			WRITE_ONCE(o->in->sk->sk_data_ready, o->in->sk->sk_state_change);
			if (kernel_sendmsg(o->in, &msg, &vec, 1, sizeof(to)) == sizeof(to))
				WRITE_ONCE(sk->sk_state, UNIX_INET_ASKED);
			else
				WRITE_ONCE(sk->sk_state, UNIX_INET_REFUSED);
		}
		if (!err) {
			o->peer = to;
			busy = -EINPROGRESS;
			WRITE_ONCE(sock->state, SS_CONNECTING);
		}
		release_sock(sk);
	}
	if (!err)
		err = unix_inet_ready(sk, timeo, busy);
	/* As with TCP, the connect that learns of the answer returns it; the next says EISCONN. */
	if (!err)
		WRITE_ONCE(sock->state, SS_CONNECTED);
	/* A refusal that an earlier call took. */
	if (err == -EPIPE)
		return -ECONNABORTED;
	return err;
}

static int unix_inet_listen(struct socket *sock, int backlog)
{
	struct sock *sk = sock->sk;
	struct unix_inet_sock *o = unix_inet(sk);
	unsigned int most = READ_ONCE(sock_net(sk)->core.sysctl_somaxconn);
	int err = -EINVAL;

	lock_sock(sk);
	if (sk->sk_state == UNIX_INET_CLOSED || sk->sk_state == UNIX_INET_LISTENING) {
		err = unix_inet_autobind(o, 0);
		if (!err)
			err = kernel_listen(unix_inet_in(sk), min_t(unsigned int, backlog, most) * UNIX_INET_HELD);
		if (!err)
			WRITE_ONCE(sk->sk_state, UNIX_INET_LISTENING);
	}
	release_sock(sk);
	return err;
}

static int unix_inet_accept(struct socket *sock, struct socket *newsock, struct proto_accept_arg *arg)
{
	struct sock *sk = sock->sk;
	struct net *net = sock_net(sk);
	struct sockaddr_storage from;
	struct unix_inet_end peer;
	struct unix_inet_sock *o;
	struct socket *in;
	struct file *file;
	int err;

	if (READ_ONCE(sk->sk_state) != UNIX_INET_LISTENING)
		return -EINVAL;
	file = do_accept(unix_inet_in(sk)->file, arg, NULL, NULL, 0);
	if (IS_ERR(file))
		return PTR_ERR(file);
	in = sock_from_file(file);
	if (!unix_inet_takes(net, &unix_inet(sk)->local, &from, kernel_getpeername(in, (struct sockaddr *)&from), &peer))
		err = -ECONNABORTED;
	else
		err = unix_inet_wrap(net, newsock, in);
	if (err) {
		fput(file);
		return err;
	}
	o = unix_inet(newsock->sk);
	o->peer = peer;
	o->local = unix_inet(sk)->local;
	/* A listener at no address in particular took this at a loopback one from a loopback peer or one bound at none, and else at the namespace's. */
	if (!o->local.addr && (!o->peer.addr || ipv4_is_loopback(o->peer.addr)))
		o->local.addr = htonl(INADDR_LOOPBACK);
	else if (!o->local.addr)
		o->local.addr = netns_ipv4_address(net);
	if (!o->peer.addr)
		o->peer.addr = o->local.addr;
	newsock->sk->sk_state = UNIX_INET_CONNECTED;
	return 0;
}

static int unix_inet_getname(struct socket *sock, struct sockaddr *uaddr, int peer)
{
	struct sock *sk = sock->sk;
	struct unix_inet_sock *o = unix_inet(sk);
	u8 state = unix_inet_answer(sk);
	struct unix_inet_end end;

	lock_sock(sk);
	if (peer) {
		end = o->peer;
	} else {
		end = o->local;
		/* A connected socket bound at no address in particular is at its peer's own for a loopback peer, and else at the namespace's. */
		if (!end.addr && ipv4_is_loopback(o->peer.addr))
			end.addr = o->peer.addr;
		else if (!end.addr && o->peer.addr)
			end.addr = netns_ipv4_address(sock_net(sk));
	}
	release_sock(sk);
	if (peer && (!end.addr || !end.port ||
		     (sk->sk_type == SOCK_STREAM && state != UNIX_INET_CONNECTED)))
		return -ENOTCONN;
	return unix_inet_sockaddr(uaddr, &end);
}

static __poll_t unix_inet_poll(struct file *file, struct socket *sock, poll_table *wait)
{
	struct sock *sk = sock->sk;
	struct socket *in = unix_inet_in(sk);
	__poll_t mask = in->ops->poll(file, in, wait);
	u8 state = READ_ONCE(sk->sk_state);

	/* What came is the answer: once it is taken, the af_unix socket says what is ready. */
	if (state == UNIX_INET_ASKED && mask & (EPOLLIN | EPOLLHUP | EPOLLERR)) {
		state = unix_inet_answer(sk);
		mask = in->ops->poll(file, in, NULL);
	}
	if (state == UNIX_INET_ASKED || state == UNIX_INET_REACHING)
		return 0;
	if (state == UNIX_INET_REFUSED) {
		mask = EPOLLIN | EPOLLRDNORM | EPOLLOUT | EPOLLWRNORM | EPOLLHUP;
		if (READ_ONCE(sk->sk_err))
			mask |= EPOLLERR;
	}
	return mask;
}

static int unix_inet_shutdown(struct socket *sock, int how)
{
	struct sock *sk = sock->sk;
	struct unix_inet_sock *o = unix_inet(sk);
	bool connected;

	lock_sock(sk);
	connected = sk->sk_type == SOCK_STREAM ? sk->sk_state != UNIX_INET_CLOSED : o->peer.addr;
	release_sock(sk);
	if (!connected)
		return -ENOTCONN;
	return unix_inet_alone(sk) ? kernel_sock_shutdown(o->in, how) : 0;
}

/* Options that would pass credentials or filter what crosses, or promise completions that never come. */
static bool unix_inet_refused(int optname)
{
	switch (optname) {
	case SO_PASSCRED:
	case SO_PASSPIDFD:
	case SO_PASSRIGHTS:
	case SO_PASSSEC:
	case SO_TIMESTAMPING_OLD:
	case SO_TIMESTAMPING_NEW:
	case SO_TXTIME:
	case SO_ATTACH_FILTER:
	case SO_ATTACH_BPF:
	case SO_ATTACH_REUSEPORT_CBPF:
	case SO_ATTACH_REUSEPORT_EBPF:
		return true;
	}
	return false;
}

/* Options that bound what the af_unix socket holds or how long a call on it waits. */
static bool unix_inet_passed(int optname)
{
	switch (optname) {
	case SO_SNDBUF:
	case SO_RCVBUF:
	case SO_SNDBUFFORCE:
	case SO_RCVBUFFORCE:
	case SO_RCVLOWAT:
	case SO_RCVTIMEO_OLD:
	case SO_RCVTIMEO_NEW:
	case SO_SNDTIMEO_OLD:
	case SO_SNDTIMEO_NEW:
		return true;
	}
	return false;
}

static int unix_inet_control(struct msghdr *msg)
{
	struct cmsghdr *cmsg;

	for_each_cmsghdr(cmsg, msg)
		if (!CMSG_OK(msg, cmsg) || cmsg->cmsg_level == SOL_UDP ||
		    (cmsg->cmsg_level == SOL_SOCKET && unix_inet_refused(cmsg->cmsg_type)))
			return -EINVAL;
	msg->msg_controllen = 0;
	return 0;
}

static int unix_inet_stream_sendmsg(struct socket *sock, struct msghdr *msg, size_t len)
{
	struct sock *sk = sock->sk;
	int err;

	if (msg->msg_flags & (MSG_OOB | MSG_FASTOPEN))
		return -EOPNOTSUPP;
	err = unix_inet_control(msg);
	if (!err)
		err = unix_inet_ready(sk, sock_sndtimeo(sk, msg->msg_flags & MSG_DONTWAIT), -EAGAIN);
	/* Not connected, or refused and already told so: as a write to a stream that is closed. */
	if (err == -ENOTCONN || err == -EPIPE)
		return sk_stream_error(sk, msg->msg_flags, -EPIPE);
	if (err)
		return err;
	msg->msg_namelen = 0;
	return sock_sendmsg(unix_inet(sk)->in, msg);
}

static int unix_inet_stream_recvmsg(struct socket *sock, struct msghdr *msg, size_t len, int flags)
{
	struct sock *sk = sock->sk;
	int err;

	if (flags & (MSG_OOB | MSG_ERRQUEUE))
		return flags & MSG_OOB ? -EINVAL : -EAGAIN;
	err = unix_inet_ready(sk, sock_rcvtimeo(sk, flags & MSG_DONTWAIT), -EAGAIN);
	/* Refused and already told so: the stream has ended. */
	if (err == -EPIPE)
		return 0;
	if (err)
		return err;
	msg->msg_name = NULL;
	/* With no room for control messages, none that a sender attached comes through. */
	msg->msg_controllen = 0;
	return sock_recvmsg(unix_inet(sk)->in, msg, flags);
}

static int unix_inet_dgram_connect(struct socket *sock, struct sockaddr_unsized *uaddr,
				   int len, int flags)
{
	struct sock *sk = sock->sk;
	struct unix_inet_sock *o = unix_inet(sk);
	struct net *net = sock_net(sk);
	struct unix_inet_end to = {};
	int err = 0;

	if (len < sizeof(uaddr->sa_family))
		return -EINVAL;
	if (uaddr->sa_family != AF_UNSPEC)
		err = unix_inet_dst(uaddr, len, &to);
	if (!err && to.addr && !unix_inet_local(net, to.addr) && !netns_ipv4_address(net))
		err = -ENETUNREACH;
	if (err)
		return err;
	lock_sock(sk);
	if (to.addr && !unix_inet_alone(sk))
		err = -EADDRNOTAVAIL;
	else if (to.addr)
		err = unix_inet_autobind(o, 0);
	if (!err)
		o->peer = to;
	release_sock(sk);
	return err;
}

/* A datagram socket's pending error, kept on itself for SO_ERROR and on its af_unix socket for a receive that waits. */
static int unix_inet_pending(struct sock *sk)
{
	int err = sock_error(sk);

	sock_error(unix_inet_in(sk)->sk);
	return err;
}

/* One datagram from in to the socket named so, sent as the kernel like a connect; -ECONNREFUSED when there is none. */
static int unix_inet_send(struct socket *in, bool gateway, __be32 addr, __be16 port,
			  const struct iov_iter *data)
{
	struct unix_inet_name name;
	struct msghdr msg = {
		.msg_name = &name,
		.msg_namelen = sizeof(name),
		.msg_flags = MSG_DONTWAIT | MSG_NOSIGNAL,
		.msg_iter = *data,
	};
	int err;

	unix_inet_mkname(&name, gateway, addr, port);
	scoped_with_kernel_creds()
		err = sock_sendmsg(in, &msg);
	return err;
}

/* Past the namespace: to a socket a gateway opened at the destination, else to the gateway behind where it is for. */
static int unix_inet_send_out(struct socket *in, const struct unix_inet_end *to,
			      const struct iov_iter *data, size_t len)
{
	struct kvec vec = { .iov_len = sizeof(*to) + len };
	struct iov_iter all, rest = *data;
	int err;

	err = unix_inet_send(in, false, to->addr, to->port, data);
	if (err != -ECONNREFUSED)
		return err;
	vec.iov_base = kvmalloc(vec.iov_len, GFP_KERNEL_ACCOUNT);
	if (!vec.iov_base)
		return -ENOMEM;
	memcpy(vec.iov_base, to, sizeof(*to));
	err = -EFAULT;
	if (copy_from_iter_full(vec.iov_base + sizeof(*to), len, &rest)) {
		iov_iter_kvec(&all, ITER_SOURCE, &vec, 1, vec.iov_len);
		err = unix_inet_send(in, true, 0, 0, &all);
	}
	kvfree(vec.iov_base);
	/* No gateway is bound, so nothing beyond the namespace is there. */
	if (err == -ECONNREFUSED)
		return -ENETUNREACH;
	return err;
}

static int unix_inet_dgram_sendmsg(struct socket *sock, struct msghdr *msg, size_t len)
{
	struct sock *sk = sock->sk;
	struct unix_inet_sock *o = unix_inet(sk);
	struct net *net = sock_net(sk);
	__be32 own = netns_ipv4_address(net);
	struct unix_inet_end to, local;
	struct socket *in;
	int err = 0;

	if (msg->msg_flags & (MSG_OOB | MSG_MORE))
		return -EOPNOTSUPP;
	if (len > UNIX_INET_DGRAM_MAX)
		return -EMSGSIZE;
	lock_sock(sk);
	to = o->peer;
	if (msg->msg_name) {
		err = unix_inet_dst(msg->msg_name, msg->msg_namelen, &to);
		if (!err && !to.port)
			err = -EINVAL;
	} else if (!to.addr) {
		err = -EDESTADDRREQ;
	}
	if (!err)
		err = unix_inet_control(msg);
	if (!err)
		err = unix_inet_autobind(o, 0);
	local = o->local;
	release_sock(sk);
	in = unix_inet_in(sk);
	if (!err && READ_ONCE(in->sk->sk_shutdown) & SEND_SHUTDOWN)
		err = -EPIPE;
	if (!err)
		err = unix_inet_pending(sk);
	if (err)
		return err;
	/* A socket connected to port 0 sends to nobody. */
	if (!to.port)
		return len;

	if (unix_inet_local(net, to.addr)) {
		err = unix_inet_send(in, false, to.addr, to.port, &msg->msg_iter);
		if (err == -ECONNREFUSED)
			err = unix_inet_send(in, false, 0, to.port, &msg->msg_iter);
	} else if (ipv4_is_loopback(local.addr)) {
		return -EINVAL;
	} else if (!own || (local.addr && local.addr != own)) {
		return -ENETUNREACH;
	} else {
		err = unix_inet_send_out(in, &to, &msg->msg_iter, len);
	}
	/* As on UDP, a connected socket's next call reports that nobody holds the port. */
	if (err == -ECONNREFUSED && !msg->msg_name) {
		WRITE_ONCE(sk->sk_err, ECONNREFUSED);
		WRITE_ONCE(in->sk->sk_err, ECONNREFUSED);
		sk_error_report(in->sk);
	}
	/* A datagram for a socket that is not there, is full or has shut down is lost, and sent all the same. */
	if (err < 0 && err != -ECONNREFUSED && err != -EAGAIN && err != -EPIPE)
		return err;
	iov_iter_advance(&msg->msg_iter, len);
	return len;
}

static int unix_inet_dgram_recvmsg(struct socket *sock, struct msghdr *msg, size_t len, int flags)
{
	struct sock *sk = sock->sk;
	struct unix_inet_sock *o = unix_inet(sk);
	struct socket *in = unix_inet_in(sk);
	struct net *net = sock_net(sk);
	struct iov_iter data = msg->msg_iter;
	struct msghdr drop = {};
	struct sockaddr_storage from;
	struct unix_inet_end end, local, peer;
	long timeo = sock_rcvtimeo(sk, flags & MSG_DONTWAIT);
	unsigned long until = jiffies + timeo;
	size_t room = msg->msg_controllen;
	void *name = msg->msg_name;
	int n, namelen;

	if (flags & (MSG_OOB | MSG_ERRQUEUE))
		return flags & MSG_OOB ? -EOPNOTSUPP : -EAGAIN;
	n = unix_inet_pending(sk);
	if (n)
		return n;
	msg->msg_controllen = 0;
	for (;;) {
		msg->msg_name = &from;
		msg->msg_namelen = 0;
		n = sock_recvmsg(in, msg, flags);
		namelen = msg->msg_namelen;
		msg->msg_name = name;
		msg->msg_namelen = 0;
		if (n == -ECONNREFUSED)
			sock_error(sk);
		if (n < 0)
			return n;
		/* An empty read with no sender is the end that a shutdown makes, not a datagram. */
		if (!n && !namelen && READ_ONCE(in->sk->sk_shutdown) & RCV_SHUTDOWN)
			return 0;
		lock_sock(sk);
		local = o->local;
		peer = o->peer;
		release_sock(sk);
		/* A sender it does not take leaves end with no port. A connected socket takes datagrams from its peer alone; a sender bound at no address in particular is the peer if the peer is in the namespace. */
		unix_inet_takes(net, &local, &from, namelen, &end);
		if (end.port && !peer.addr)
			break;
		if (end.port && end.port == peer.port && end.addr == peer.addr)
			break;
		if (end.port && end.port == peer.port && !end.addr && unix_inet_local(net, peer.addr))
			break;
		if (flags & MSG_PEEK)
			kernel_recvmsg(in, &drop, NULL, 0, 0, MSG_DONTWAIT);
		/* Nothing of what it drops stays in the caller's buffer. */
		msg->msg_iter = data;
		iov_iter_zero(min_t(size_t, n, iov_iter_count(&data)), &msg->msg_iter);
		msg->msg_iter = data;
		msg->msg_flags &= ~MSG_TRUNC;
		if (signal_pending(current))
			return sock_intr_errno(timeo);
		cond_resched();
		/* What it drops does not put off the end of its wait. */
		if (timeo && timeo != MAX_SCHEDULE_TIMEOUT && time_after_eq(jiffies, until))
			return -EAGAIN;
	}
	/* A sender bound at no address in particular is at the peer's for a connected socket, and else at the one its datagram came to. */
	if (!end.addr && peer.addr)
		end.addr = peer.addr;
	else if (!end.addr && (!local.addr || ipv4_is_loopback(local.addr)))
		end.addr = htonl(INADDR_LOOPBACK);
	else if (!end.addr)
		end.addr = netns_ipv4_address(net);
	if (name)
		msg->msg_namelen = unix_inet_sockaddr(name, &end);
	if (READ_ONCE(o->pktinfo)) {
		/* Where it was for: the address the socket is bound at, else a loopback one from a sender in the namespace and the namespace's from any other. */
		struct in_pktinfo info = {
			.ipi_ifindex = unix_inet_local(net, end.addr) ? LOOPBACK_IFINDEX : NET_VIEW_ETH_IFINDEX,
			.ipi_addr.s_addr = local.addr ?: (ipv4_is_loopback(end.addr) ? htonl(INADDR_LOOPBACK) :
											netns_ipv4_address(net)),
		};

		info.ipi_spec_dst = info.ipi_addr;
		msg->msg_controllen = room;
		put_cmsg(msg, SOL_IP, IP_PKTINFO, sizeof(info), &info);
	}
	return n;
}

static int unix_inet_release(struct socket *sock)
{
	struct sock *sk = sock->sk;
	struct unix_inet_group *group;

	if (!sk)
		return 0;
	group = unix_inet(sk)->group;
	if (group) {
		mutex_lock(&unix_inet_groups_lock);
		if (!--group->members) {
			list_del(&group->list);
			fput(group->file);
			kfree(group);
		}
		mutex_unlock(&unix_inet_groups_lock);
	}
	fput(unix_inet(sk)->in->file);
	sock_orphan(sk);
	sock->sk = NULL;
	sock_put(sk);
	return 0;
}

#define UNIX_INET_IP_IGNORED	(BIT_ULL(IP_TOS) | BIT_ULL(IP_TTL) | BIT_ULL(IP_RECVERR) | \
				 BIT_ULL(IP_MTU_DISCOVER) | BIT_ULL(IP_FREEBIND) | \
				 BIT_ULL(IP_BIND_ADDRESS_NO_PORT))
#define UNIX_INET_TCP_IGNORED	(BIT_ULL(TCP_NODELAY) | BIT_ULL(TCP_MAXSEG) | BIT_ULL(TCP_CORK) | \
				 BIT_ULL(TCP_KEEPIDLE) | BIT_ULL(TCP_KEEPINTVL) | BIT_ULL(TCP_KEEPCNT) | \
				 BIT_ULL(TCP_SYNCNT) | BIT_ULL(TCP_LINGER2) | BIT_ULL(TCP_DEFER_ACCEPT) | \
				 BIT_ULL(TCP_WINDOW_CLAMP) | BIT_ULL(TCP_QUICKACK) | \
				 BIT_ULL(TCP_CONGESTION) | BIT_ULL(TCP_USER_TIMEOUT) | \
				 BIT_ULL(TCP_FASTOPEN) | BIT_ULL(TCP_FASTOPEN_CONNECT) | \
				 BIT_ULL(TCP_NOTSENT_LOWAT))

static int unix_inet_setsockopt(struct socket *sock, int level, int optname,
				sockptr_t optval, unsigned int optlen)
{
	struct sock *sk = sock->sk;
	struct unix_inet_sock *o = unix_inet(sk);
	u64 set = level == SOL_IP ? UNIX_INET_IP_IGNORED :
		  level == SOL_TCP && sk->sk_type == SOCK_STREAM ? UNIX_INET_TCP_IGNORED : 0;
	char name[IFNAMSIZ] = {};
	int val, err;

	if (level == SOL_IP && optname == IP_PKTINFO) {
		err = copy_safe_from_sockptr(&val, sizeof(val), optval, optlen);
		if (!err)
			WRITE_ONCE(o->pktinfo, val);
		return err;
	}
	if (level != SOL_SOCKET)
		return optname >= 0 && optname < BITS_PER_LONG_LONG && (set & BIT_ULL(optname)) ?
		       0 : -ENOPROTOOPT;
	/* All but loopback leaves by the other interface, so binding to that one is a no-op. */
	if (optname == SO_BINDTODEVICE) {
		if (copy_from_sockptr(name, optval, min(optlen, IFNAMSIZ - 1)))
			return -EFAULT;
		if (!name[0])
			return 0;
		val = net_view_index(sock_net(sk), name);
		return !val ? -ENODEV : val == LOOPBACK_IFINDEX ? -EOPNOTSUPP : 0;
	}
	if (optname == SO_BINDTOIFINDEX)
		return copy_safe_from_sockptr(&val, sizeof(val), optval, optlen) ?:
		       (val < 0 ? -EINVAL : val == LOOPBACK_IFINDEX ? -EOPNOTSUPP : 0);
	/* Generic code keeps this option to sockets of an IP stack. */
	if (optname == SO_REUSEPORT) {
		err = copy_safe_from_sockptr(&val, sizeof(val), optval, optlen);
		if (!err) {
			lock_sock(sk);
			sk->sk_reuseport = !!val;
			release_sock(sk);
		}
		return err;
	}
	if (unix_inet_refused(optname))
		return -EOPNOTSUPP;
	err = sock_setsockopt(sock, level, optname, optval, optlen);
	if (!err && unix_inet_passed(optname))
		err = sock_setsockopt(unix_inet_in(sk), level, optname, optval, optlen);
	return err;
}

/* A stream of af_unix never holds data back to fill a segment, so TCP_NODELAY reads as set. */
static int unix_inet_getsockopt(struct socket *sock, int level, int optname,
				char __user *optval, int __user *optlen)
{
	int len, val = 1;

	if (level != SOL_TCP || optname != TCP_NODELAY || sock->type != SOCK_STREAM)
		return -ENOPROTOOPT;
	if (get_user(len, optlen) || len < 0)
		return len < 0 ? -EINVAL : -EFAULT;
	len = min_t(int, len, sizeof(val));
	if (put_user(len, optlen) || copy_to_user(optval, &val, len))
		return -EFAULT;
	return 0;
}

static int unix_inet_ioctl(struct socket *sock, unsigned int cmd, unsigned long arg)
{
	struct socket *in = unix_inet_in(sock->sk);

	switch (cmd) {
	case SIOCINQ:
	case SIOCOUTQ:
		return in->ops->ioctl(in, cmd, arg);
	}
	return -ENOIOCTLCMD;
}

static const struct proto_ops unix_inet_stream_ops = {
	.family		= PF_INET,
	.owner		= THIS_MODULE,
	.release	= unix_inet_release,
	.bind		= unix_inet_bind,
	.connect	= unix_inet_stream_connect,
	.socketpair	= sock_no_socketpair,
	.accept		= unix_inet_accept,
	.getname	= unix_inet_getname,
	.poll		= unix_inet_poll,
	.ioctl		= unix_inet_ioctl,
	.listen		= unix_inet_listen,
	.shutdown	= unix_inet_shutdown,
	.setsockopt	= unix_inet_setsockopt,
	.getsockopt	= unix_inet_getsockopt,
	.sendmsg	= unix_inet_stream_sendmsg,
	.recvmsg	= unix_inet_stream_recvmsg,
	.mmap		= sock_no_mmap,
};

static const struct proto_ops unix_inet_dgram_ops = {
	.family		= PF_INET,
	.owner		= THIS_MODULE,
	.release	= unix_inet_release,
	.bind		= unix_inet_bind,
	.connect	= unix_inet_dgram_connect,
	.socketpair	= sock_no_socketpair,
	.accept		= sock_no_accept,
	.getname	= unix_inet_getname,
	.poll		= unix_inet_poll,
	.ioctl		= unix_inet_ioctl,
	.listen		= sock_no_listen,
	.shutdown	= unix_inet_shutdown,
	.setsockopt	= unix_inet_setsockopt,
	.getsockopt	= unix_inet_getsockopt,
	.sendmsg	= unix_inet_dgram_sendmsg,
	.recvmsg	= unix_inet_dgram_recvmsg,
	.mmap		= sock_no_mmap,
};

static int unix_inet_create(struct net *net, struct socket *sock, int protocol, int kern)
{
	int proto = sock->type == SOCK_STREAM ? IPPROTO_TCP : IPPROTO_UDP;
	struct file *file;
	int err;

	if (sock->type != SOCK_STREAM && sock->type != SOCK_DGRAM)
		return -ESOCKTNOSUPPORT;
	if (protocol && protocol != proto)
		return -EPROTONOSUPPORT;
	if (kern)
		return -EAFNOSUPPORT;
	file = ib_socket(net, sock->type, 0);
	if (IS_ERR(file))
		return PTR_ERR(file);
	err = unix_inet_wrap(net, sock, sock_from_file(file));
	if (err)
		fput(file);
	return err;
}

static const struct net_proto_family unix_inet_family = {
	.family	= PF_INET,
	.create	= unix_inet_create,
	.owner	= THIS_MODULE,
};

int __init ib_frontend_init(void)
{
	return proto_register(&unix_inet_proto, 1) ?: sock_register(&unix_inet_family);
}
