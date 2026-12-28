/* SPDX-License-Identifier: GPL-2.0 WITH Linux-syscall-note */
#ifndef _UAPI_INET_BROKER_H
#define _UAPI_INET_BROKER_H

#include <linux/ioctl.h>
#include <linux/types.h>

/* type is SOCK_STREAM or SOCK_DGRAM. No addr and no port name the gateway; else both are set, and addr is neither a loopback address nor the namespace's own. */
struct ib_bind {
	__u32	type;
	__be32	addr;
	__be16	port;
	__u16	reserved;
};

/* On /dev/inet-broker: an O_NONBLOCK, O_CLOEXEC af_unix socket bound so where the AF_INET sockets of the opener's network namespace have theirs. */
#define IB_SOCKET _IOW(0xb7, 1, struct ib_bind)

/* Identity of the controller's network and its private transport namespace. */
struct ib_info {
	__aligned_u64	cookie;
	__be32		addr;
	__u32		reserved;
};
#define IB_INFO _IOR(0xb7, 2, struct ib_info)

#endif
