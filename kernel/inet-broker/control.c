// SPDX-License-Identifier: GPL-2.0
/* What frontend.c keeps for a network namespace: its address, and a transport namespace, which no process is in, for the af_unix sockets its AF_INET sockets drive. /dev/inet-broker makes a relay sockets there. */

#include <linux/capability.h>
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/inet.h>
#include <linux/miscdevice.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/net.h>
#include <linux/nsproxy.h>
#include <linux/pid_namespace.h>
#include <linux/sysctl.h>
#include <linux/uaccess.h>
#include <net/net_namespace.h>
#include <net/netns/generic.h>
#include <net/sock.h>

#include "broker.h"
#include "inet_broker.h"
#include "netview.h"

/* A gateway takes the first datagram of every flow that leaves its namespace. */
#define IB_DGRAM_QLEN	1024

struct ib_net {
	__be32			address;
	struct ctl_table_header	*ctl;
	struct mutex		making;
	/* Set once, under making, and held until this namespace ends. */
	struct net		*transport;
};

static unsigned int ib_net_id __read_mostly;

static struct ib_net *ib_net(const struct net *net)
{
	return net_generic(net, ib_net_id);
}

__be32 netns_ipv4_address(const struct net *net)
{
	return READ_ONCE(ib_net(net)->address);
}

/* Never from ib_net_init(): setting a namespace up would make another without end. */
static struct net *ib_transport(struct net *net)
{
	struct ib_net *ns = ib_net(net);
	struct net *transport = smp_load_acquire(&ns->transport);

	if (transport)
		return transport;
	mutex_lock(&ns->making);
	transport = ns->transport;
	if (!transport) {
		transport = copy_net_ns(CLONE_NEWNET, &init_user_ns, net);
		if (!IS_ERR(transport)) {
			WRITE_ONCE(transport->unx.sysctl_max_dgram_qlen, IB_DGRAM_QLEN);
			smp_store_release(&ns->transport, transport);
		}
	}
	mutex_unlock(&ns->making);
	return transport;
}

bool ib_inner(const struct net *net, const struct socket *in)
{
	return sock_net(in->sk) == smp_load_acquire(&ib_net(net)->transport);
}

/* The one place a socket is made in a transport namespace. Landlock reads the file of a socket found by name, so each has one. SO_PASSRIGHTS starts off, for what it accepts too. */
struct file *ib_socket(struct net *net, int type, int flags)
{
	struct net *transport = ib_transport(net);
	struct socket *sock;
	int err;

	if (IS_ERR(transport))
		return ERR_CAST(transport);
	err = __sock_create(transport, AF_UNIX, type, 0, &sock, 0);
	if (err)
		return ERR_PTR(err);
	sock->sk->sk_scm_rights = 0;
	return sock_alloc_file(sock, flags, NULL);
}

/* A relay's socket leaves here bound, and af_unix binds none twice. */
static struct file *ib_bound(struct net *net, const struct ib_bind *at)
{
	struct file *file = ib_socket(net, at->type, O_NONBLOCK);
	int err;

	if (IS_ERR(file))
		return file;
	err = ib_bind(net, sock_from_file(file), at->addr, at->port);
	if (err) {
		fput(file);
		return ERR_PTR(err);
	}
	return file;
}

/* Nothing that runs in a container opens or uses a controller, whatever it was given or handed. */
static bool ib_outside(void)
{
	return task_active_pid_ns(current) == &init_pid_ns;
}

static int ib_open(struct inode *inode, struct file *file)
{
	if (!capable(CAP_SYS_ADMIN) || !ib_outside())
		return -EPERM;
	file->private_data = get_net(current->nsproxy->net_ns);
	return 0;
}

static int ib_release(struct inode *inode, struct file *file)
{
	put_net(file->private_data);
	return 0;
}

static long ib_ioctl(struct file *file, unsigned int cmd, unsigned long arg)
{
	struct net *net = file->private_data;
	struct ib_bind at;

	if (!ib_outside())
		return -EPERM;
	if (cmd == IB_INFO) {
		struct net *transport = smp_load_acquire(&ib_net(net)->transport);
		struct ib_info info = { .addr = netns_ipv4_address(net) };

		if (!transport || !info.addr)
			return -ENODEV;
		info.cookie = transport->net_cookie;
		return copy_to_user((void __user *)arg, &info, sizeof(info)) ? -EFAULT : 0;
	}
	if (cmd != IB_SOCKET)
		return -ENOTTY;
	if (copy_from_user(&at, (void __user *)arg, sizeof(at)))
		return -EFAULT;
	if ((at.type != SOCK_STREAM && at.type != SOCK_DGRAM) || at.reserved)
		return -EINVAL;
	return FD_ADD(O_CLOEXEC, ib_bound(file->private_data, &at));
}

static const struct file_operations ib_fops = {
	.owner		= THIS_MODULE,
	.open		= ib_open,
	.release	= ib_release,
	.unlocked_ioctl	= ib_ioctl,
};

static struct miscdevice ib_device = {
	.minor	= MISC_DYNAMIC_MINOR,
	.name	= "inet-broker",
	.mode	= 0600,
	.fops	= &ib_fops,
};

static int ib_address_sysctl(const struct ctl_table *table, int write,
				    void *buffer, size_t *lenp, loff_t *ppos)
{
	struct net *net = table->extra1;
	char text[INET_ADDRSTRLEN];
	struct ctl_table tmp = { .data = text, .maxlen = sizeof(text) };
	__be32 addr = netns_ipv4_address(net), had;
	int err;

	if (write && (!capable(CAP_NET_ADMIN) || net->user_ns != &init_user_ns))
		return -EPERM;
	snprintf(text, sizeof(text), "%pI4", &addr);
	err = proc_dostring(&tmp, write, buffer, lenp, ppos);
	if (err || !write)
		return err;
	if (!in4_pton(text, -1, (u8 *)&addr, -1, NULL) || !addr || ipv4_is_loopback(addr))
		return -EINVAL;
	had = cmpxchg(&ib_net(net)->address, 0, addr);
	return had && had != addr ? -EBUSY : 0;
}

static const struct ctl_table ib_table[] = {
	{
		.procname	= "inet_address",
		.maxlen		= INET_ADDRSTRLEN,
		.mode		= 0644,
		.proc_handler	= ib_address_sysctl,
	},
};

static int __net_init ib_net_init(struct net *net)
{
	struct ib_net *un = ib_net(net);
	struct ctl_table *table;

	mutex_init(&un->making);
	table = kmemdup(ib_table, sizeof(ib_table), GFP_KERNEL);
	if (!table)
		return -ENOMEM;
	table[0].extra1 = net;
	un->ctl = register_net_sysctl_sz(net, "net/unix", table, ARRAY_SIZE(ib_table));
	if (!un->ctl) {
		kfree(table);
		return -ENOMEM;
	}
	return 0;
}

static void __net_exit ib_net_exit(struct net *net)
{
	struct ib_net *un = ib_net(net);
	const struct ctl_table *table = un->ctl->ctl_table_arg;

	unregister_net_sysctl_table(un->ctl);
	kfree(table);
	if (un->transport)
		put_net(un->transport);
}

static struct pernet_operations ib_net_ops = {
	.init = ib_net_init,
	.exit = ib_net_exit,
	.id = &ib_net_id,
	.size = sizeof(struct ib_net),
};

static int __init ib_init(void)
{
	return register_pernet_subsys(&ib_net_ops) ?: ib_frontend_init() ?: misc_register(&ib_device);
}
device_initcall(ib_init);
