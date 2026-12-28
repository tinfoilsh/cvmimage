// SPDX-License-Identifier: GPL-2.0
/* lo and eth0 as route netlink and the interface ioctls show them. */
#include <linux/if_arp.h>
#include <linux/in.h>
#include <linux/inetdevice.h>
#include <linux/netdevice.h>
#include <linux/rtnetlink.h>
#include <net/net_namespace.h>
#include <net/netlink.h>
#include <net/pkt_sched.h>
#include <net/rtnetlink.h>
#include <net/sock.h>

#include "netview.h"

#define NET_VIEW_LINKS		2
#define NET_VIEW_ETH_IFINDEX	2
#define NET_VIEW_LO_MTU		65536
#define NET_VIEW_LO_PREFIXLEN	8
/* The /16 that every namespace's address is drawn from. */
#define NET_VIEW_ETH_PREFIXLEN	16
/* The CVM's own address, first of that /16, is each namespace's gateway. */
#define NET_VIEW_GATEWAY_HOST	1
#define NET_VIEW_DOCKER_MAC_PREFIX	{ 0x02, 0x42 }

struct net_view_link {
	const char	*name;
	int		index;
	unsigned short	type;
	unsigned int	flags;
	unsigned int	mtu;
	u8		hw[ETH_ALEN];
	__be32		addr;
	u8		prefixlen;
	u8		scope;
};

static bool net_view_link(const struct net *net, int index,
			  struct net_view_link *link)
{
	__be32 own = netns_ipv4_address(net);

	if (index == LOOPBACK_IFINDEX)
		*link = (struct net_view_link){
			.name = "lo",
			.type = ARPHRD_LOOPBACK,
			.flags = IFF_UP | IFF_LOOPBACK | IFF_RUNNING |
				 IFF_LOWER_UP,
			.mtu = NET_VIEW_LO_MTU,
			.addr = htonl(INADDR_LOOPBACK),
			.prefixlen = NET_VIEW_LO_PREFIXLEN,
			.scope = RT_SCOPE_HOST,
		};
	else if (index == NET_VIEW_ETH_IFINDEX && own)
		*link = (struct net_view_link){
			.name = "eth0",
			.type = ARPHRD_ETHER,
			.flags = IFF_UP | IFF_MULTICAST | IFF_RUNNING |
				 IFF_LOWER_UP,
			.mtu = ETH_DATA_LEN,
			.addr = own,
			.prefixlen = NET_VIEW_ETH_PREFIXLEN,
			.scope = RT_SCOPE_UNIVERSE,
			.hw = NET_VIEW_DOCKER_MAC_PREFIX,
		};
	else
		return false;
	if (index == NET_VIEW_ETH_IFINDEX)
		memcpy(link->hw + ETH_ALEN - sizeof(own), &own, sizeof(own));
	link->index = index;
	return true;
}

int net_view_index(const struct net *net, const char *name)
{
	struct net_view_link link;
	int index;

	for (index = 1; index <= NET_VIEW_LINKS; index++)
		if (net_view_link(net, index, &link) &&
		    !strncmp(name, link.name, IFNAMSIZ))
			return index;
	return 0;
}

static void net_view_sin(struct sockaddr *sa, __be32 addr)
{
	struct sockaddr_in *sin = (struct sockaddr_in *)sa;

	memset(sin, 0, sizeof(*sin));
	sin->sin_family = AF_INET;
	sin->sin_addr.s_addr = addr;
}

int dev_ioctl(struct net *net, unsigned int cmd, struct ifreq *ifr,
	      void __user *data, bool *need_copyout)
{
	struct net_view_link link;
	int index = cmd == SIOCGIFNAME ? ifr->ifr_ifindex :
					 net_view_index(net, ifr->ifr_name);

	if (need_copyout)
		*need_copyout = cmd != SIOCSIFFLAGS;
	if (!net_view_link(net, index, &link))
		return -ENODEV;
	switch (cmd) {
	case SIOCGIFNAME:
		strscpy(ifr->ifr_name, link.name);
		return 0;
	case SIOCGIFINDEX:
		ifr->ifr_ifindex = index;
		return 0;
	case SIOCGIFFLAGS:
		ifr->ifr_flags = (short)link.flags;
		return 0;
	case SIOCGIFMTU:
		ifr->ifr_mtu = link.mtu;
		return 0;
	case SIOCGIFHWADDR:
		memset(&ifr->ifr_hwaddr, 0, sizeof(ifr->ifr_hwaddr));
		memcpy(ifr->ifr_hwaddr.sa_data, link.hw, ETH_ALEN);
		ifr->ifr_hwaddr.sa_family = link.type;
		return 0;
	case SIOCGIFADDR:
		net_view_sin(&ifr->ifr_addr, link.addr);
		return 0;
	case SIOCGIFNETMASK:
		net_view_sin(&ifr->ifr_netmask, inet_make_mask(link.prefixlen));
		return 0;
	case SIOCSIFFLAGS:
		if (!ns_capable(net->user_ns, CAP_NET_ADMIN) ||
		    (((u16)ifr->ifr_flags ^ link.flags) & ~IFF_VOLATILE))
			return -EPERM;
		return 0;
	}
	return -EOPNOTSUPP;
}

int dev_ifconf(struct net *net, struct ifconf __user *uifc)
{
	struct net_view_link link;
	struct ifconf ifc;
	int index, done = 0;

	if (copy_from_user(&ifc, uifc, sizeof(ifc)))
		return -EFAULT;
	for (index = 1; index <= NET_VIEW_LINKS; index++) {
		struct ifreq ifr = {};

		if (!net_view_link(net, index, &link))
			continue;
		if (ifc.ifc_buf) {
			if (done + (int)sizeof(ifr) > ifc.ifc_len)
				break;
			strscpy(ifr.ifr_name, link.name);
			net_view_sin(&ifr.ifr_addr, link.addr);
			if (copy_to_user(ifc.ifc_buf + done, &ifr, sizeof(ifr)))
				return -EFAULT;
		}
		done += sizeof(ifr);
	}
	return put_user(done, &uifc->ifc_len);
}

static int net_view_fill(struct sk_buff *skb, int type,
			 const struct net_view_link *link, u32 portid, u32 seq,
			 int flags)
{
	size_t len = type == RTM_NEWADDR ? sizeof(struct ifaddrmsg) :
		     type == RTM_NEWROUTE ? sizeof(struct rtmsg) :
					    sizeof(struct ifinfomsg);
	struct nlmsghdr *nlh = nlmsg_put(skb, portid, seq, type, len, flags);
	int err;

	if (!nlh)
		return -EMSGSIZE;
	if (type == RTM_NEWADDR) {
		*(struct ifaddrmsg *)nlmsg_data(nlh) = (struct ifaddrmsg){
			.ifa_family = AF_INET,
			.ifa_prefixlen = link->prefixlen,
			.ifa_flags = IFA_F_PERMANENT,
			.ifa_scope = link->scope,
			.ifa_index = link->index,
		};
		err = nla_put_in_addr(skb, IFA_ADDRESS, link->addr) ||
		      nla_put_in_addr(skb, IFA_LOCAL, link->addr) ||
		      nla_put_string(skb, IFA_LABEL, link->name);
	} else if (type == RTM_NEWROUTE) {
		__be32 mask = inet_make_mask(link->prefixlen);

		*(struct rtmsg *)nlmsg_data(nlh) = (struct rtmsg){
			.rtm_family = AF_INET,
			.rtm_table = RT_TABLE_MAIN,
			.rtm_protocol = RTPROT_BOOT,
			.rtm_scope = RT_SCOPE_UNIVERSE,
			.rtm_type = RTN_UNICAST,
		};
		err = nla_put_u32(skb, RTA_OIF, link->index) ||
		      nla_put_in_addr(skb, RTA_GATEWAY, (link->addr & mask) |
				      htonl(NET_VIEW_GATEWAY_HOST));
	} else {
		*(struct ifinfomsg *)nlmsg_data(nlh) = (struct ifinfomsg){
			.ifi_type = link->type,
			.ifi_index = link->index,
			.ifi_flags = link->flags,
		};
		err = nla_put_string(skb, IFLA_IFNAME, link->name) ||
		      nla_put_u32(skb, IFLA_MTU, link->mtu) ||
		      nla_put_u32(skb, IFLA_TXQLEN, DEFAULT_TX_QUEUE_LEN) ||
		      nla_put(skb, IFLA_ADDRESS, ETH_ALEN, link->hw);
	}
	if (err) {
		nlmsg_cancel(skb, nlh);
		return -EMSGSIZE;
	}
	nlmsg_end(skb, nlh);
	return 0;
}

/* Links, IPv4 addresses or eth0's default route; other dumps are empty. */
static int net_view_dump(struct sk_buff *skb, struct netlink_callback *cb)
{
	u8 family = ((struct rtgenmsg *)nlmsg_data(cb->nlh))->rtgen_family;
	int type = cb->nlh->nlmsg_type, err = 0;
	struct net_view_link link;
	unsigned long index;

	if (type != RTM_GETLINK &&
	    ((type != RTM_GETADDR && type != RTM_GETROUTE) ||
	     (family != AF_UNSPEC && family != AF_INET)))
		return 0;
	for (index = cb->args[0] + 1; index <= NET_VIEW_LINKS; index++) {
		if (net_view_link(sock_net(skb->sk), index, &link) &&
		    (type != RTM_GETROUTE || index == NET_VIEW_ETH_IFINDEX)) {
			err = net_view_fill(skb, type & ~RTNL_KIND_MASK, &link,
					    NETLINK_CB(cb->skb).portid,
					    cb->nlh->nlmsg_seq, NLM_F_MULTI);
			if (err)
				break;
		}
		cb->args[0] = index;
	}
	return err && !skb->len ? err : skb->len;
}

/* The link that a link request names by index or, without one, by name. */
static bool net_view_named(const struct net *net, const struct nlmsghdr *nlh,
			   struct net_view_link *link)
{
	const struct ifinfomsg *ifm = nlmsg_data(nlh);
	char name[IFNAMSIZ] = "";
	struct nlattr *a;

	if (nlmsg_len(nlh) < sizeof(*ifm))
		return false;
	a = nlmsg_find_attr(nlh, sizeof(*ifm), IFLA_IFNAME);
	if (!ifm->ifi_index && a)
		nla_strscpy(name, a, sizeof(name));
	return net_view_link(net, ifm->ifi_index ?: net_view_index(net, name),
			     link);
}

/* Only a request for what already is succeeds, and it changes nothing. */
static int net_view_change(struct sk_buff *skb, struct nlmsghdr *nlh)
{
	const struct ifinfomsg *ifm = nlmsg_data(nlh);
	const struct ifaddrmsg *ifa = nlmsg_data(nlh);
	struct net *net = sock_net(skb->sk);
	struct net_view_link link;
	unsigned int change;
	bool found = false;
	struct nlattr *a;
	int rem;

	if (!netlink_net_capable(skb, CAP_NET_ADMIN))
		return -EPERM;
	switch (nlh->nlmsg_type) {
	case RTM_NEWLINK:
	case RTM_SETLINK:
		if ((nlh->nlmsg_flags & NLM_F_EXCL) ||
		    !net_view_named(net, nlh, &link))
			break;
		nlmsg_for_each_attr(a, nlh, sizeof(*ifm), rem)
			if (nla_type(a) != IFLA_IFNAME ||
			    nla_strcmp(a, link.name))
				return -EPERM;
		change = ifm->ifi_change ?: (ifm->ifi_flags ? ~0U : 0);
		return (ifm->ifi_flags ^ link.flags) & change & ~IFF_VOLATILE ?
		       -EPERM : 0;
	case RTM_NEWADDR:
		if (nlmsg_len(nlh) < sizeof(*ifa) ||
		    ifa->ifa_family != AF_INET ||
		    !net_view_link(net, ifa->ifa_index, &link) ||
		    ifa->ifa_prefixlen != link.prefixlen)
			break;
		nlmsg_for_each_attr(a, nlh, sizeof(*ifa), rem) {
			if (nla_type(a) != IFA_LOCAL &&
			    nla_type(a) != IFA_ADDRESS)
				continue;
			if (nla_len(a) != sizeof(link.addr) ||
			    nla_get_in_addr(a) != link.addr)
				return -EPERM;
			found = true;
		}
		return found ? 0 : -EPERM;
	}
	return -EPERM;
}

static int net_view_rcv_msg(struct sk_buff *skb, struct nlmsghdr *nlh,
			    struct netlink_ext_ack *extack)
{
	struct net *net = sock_net(skb->sk);
	struct netlink_dump_control dump = { .dump = net_view_dump };
	struct net_view_link link;
	struct sk_buff *reply;
	int err;

	if (nlh->nlmsg_type > RTM_MAX)
		return -EOPNOTSUPP;
	if (nlmsg_len(nlh) < sizeof(struct rtgenmsg))
		return 0;
	if (rtnl_msgtype_kind(nlh->nlmsg_type) != RTNL_KIND_GET)
		return net_view_change(skb, nlh);
	if ((nlh->nlmsg_flags & NLM_F_DUMP) == NLM_F_DUMP)
		return netlink_dump_start(net->rtnl, skb, nlh, &dump);
	if (nlh->nlmsg_type != RTM_GETLINK)
		return -EOPNOTSUPP;
	if (!net_view_named(net, nlh, &link))
		return -ENODEV;

	reply = nlmsg_new(NLMSG_DEFAULT_SIZE, GFP_KERNEL);
	if (!reply)
		return -ENOBUFS;
	err = net_view_fill(reply, RTM_NEWLINK, &link, NETLINK_CB(skb).portid,
			    nlh->nlmsg_seq, 0);
	if (err) {
		kfree_skb(reply);
		return err;
	}
	return nlmsg_unicast(net->rtnl, reply, NETLINK_CB(skb).portid);
}

static void net_view_rcv(struct sk_buff *skb)
{
	netlink_rcv_skb(skb, net_view_rcv_msg);
}

static int __net_init net_view_net_init(struct net *net)
{
	struct netlink_kernel_cfg cfg = {
		.groups = RTNLGRP_MAX,
		.input = net_view_rcv,
		.flags = NL_CFG_F_NONROOT_RECV,
	};

	net->rtnl = netlink_kernel_create(net, NETLINK_ROUTE, &cfg);
	return net->rtnl ? 0 : -ENOMEM;
}

static void __net_exit net_view_net_exit(struct net *net)
{
	netlink_kernel_release(net->rtnl);
	net->rtnl = NULL;
}

static struct pernet_operations net_view_net_ops = {
	.init = net_view_net_init,
	.exit = net_view_net_exit,
};

void __init rtnetlink_init(void)
{
	if (register_pernet_subsys(&net_view_net_ops))
		panic("rtnetlink_init: cannot initialize rtnetlink\n");
}
