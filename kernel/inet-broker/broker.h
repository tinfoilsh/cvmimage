/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _INET_BROKER_H
#define _INET_BROKER_H

#include <linux/types.h>

struct file;
struct net;
struct socket;

/* An unbound af_unix socket of type in net's transport namespace. */
struct file *ib_socket(struct net *net, int type, int flags);
/* Whether in is in net's transport namespace. */
bool ib_inner(const struct net *net, const struct socket *in);
int ib_bind(struct net *net, struct socket *in, __be32 addr, __be16 port);
int ib_frontend_init(void);

#endif
