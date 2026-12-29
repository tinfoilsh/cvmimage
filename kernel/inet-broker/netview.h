/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _UNIX_INET_NETVIEW_H
#define _UNIX_INET_NETVIEW_H

#include <linux/types.h>

/* eth0 in the view; lo is LOOPBACK_IFINDEX. */
#define NET_VIEW_ETH_IFINDEX	2

struct net;

__be32 netns_ipv4_address(const struct net *net);
int net_view_index(const struct net *net, const char *name);

#endif
