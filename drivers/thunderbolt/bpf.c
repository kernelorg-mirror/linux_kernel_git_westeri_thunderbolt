// SPDX-License-Identifier: GPL-2.0
/*
 * BPF support
 *
 * Copyright (C) 2026, Intel Corporation
 * Author: Mika Westerberg <mika.westerberg@linux.intel.com>
 */

#include <linux/bpf.h>
#include <linux/bpf_verifier.h>
#include <linux/btf.h>
#include <linux/btf_ids.h>
#include <linux/init.h>
#include <linux/list.h>
#include <linux/module.h>
#include <linux/mutex.h>

#include "tb.h"

/**
 * struct tb_bpf_ops - BPF callbacks to attach to a domain or router.
 * @vendor: Vendor ID of the router. Can be used to limit for which routers
 *	    the @switch_fixup and @port_fixup are called. %0 means all.
 * @device: Device ID of the router. Can be used to limit for which routers
 *	    the @switch_fixup and @port_fixup are called. %0 means all.
 * @list: Multiple structures are linked via this
 * @switch_fixup: Optional callback called after router is initialized
 *		  (after quirks have been applied)
 * @port_fixup: Optional callback called after adapter is initialized
 * @clx_preference: Optional callback called to determine which
 *		    CL-states to enable
 * @tunnel_preference: Optional callback called to determine if given
 *		       source and destination adapter pair should be
 *		       preferred for tunnel creation.
 * @counter_preference: Optional callback called to determine if packets
 *			of a path between given source and destination
 *			adapter should be counted.
 */
struct tb_bpf_ops {
	u16 vendor;
	u16 device;

	/* private */
	struct list_head list;

	void (*switch_fixup)(struct tb_switch *sw);
	void (*port_fixup)(struct tb_port *port);
	int (*clx_preference)(const struct tb_switch *sw);
	int (*tunnel_preference)(const struct tb_port *src,
				 const struct tb_port *dst);
	int (*counter_preference)(const struct tb_port *src, int src_hopid,
				  const struct tb_port *dst, int dst_hopid);
};

/*
 * Protects the tb_bpf_ops_list. If you need to take both domain lock
 * and this, take domain lock first.
 */
static DEFINE_MUTEX(tb_bpf_ops_list_lock);
static LIST_HEAD(tb_bpf_ops_list);

static const struct btf_type *tb_switch_struct;
static const struct btf_type *tb_port_struct;

static void __tb_bpf_switch_fixup(struct tb_switch *sw)
{
}

static void __tb_bpf_port_fixup(struct tb_port *port)
{
}

static int __tb_bpf_clx_preference(const struct tb_switch *sw)
{
	return -EOPNOTSUPP;
}

static int __tb_bpf_tunnel_preference(const struct tb_port *src,
				      const struct tb_port *dst)
{
	return -EOPNOTSUPP;
}

static int __tb_bpf_counter_preference(const struct tb_port *src, int src_hopid,
				       const struct tb_port *dst, int dst_hopid)
{
	return -EOPNOTSUPP;
}

static struct tb_bpf_ops __tb_bpf_ops = {
	.switch_fixup = __tb_bpf_switch_fixup,
	.port_fixup = __tb_bpf_port_fixup,
	.clx_preference = __tb_bpf_clx_preference,
	.tunnel_preference = __tb_bpf_tunnel_preference,
	.counter_preference = __tb_bpf_counter_preference,
};

static bool tb_bpf_is_valid_access(int off, int size, enum bpf_access_type type,
				   const struct bpf_prog *prog,
				   struct bpf_insn_access_aux *info)
{
	return bpf_tracing_btf_ctx_access(off, size, type, prog, info);
}

static int tb_bpf_ops_btf_struct_access(struct bpf_verifier_log *log,
					const struct bpf_reg_state *reg,
					int off, int size)
{
	const struct btf_type *t;
	size_t end;

	t = btf_type_by_id(reg->btf, reg->btf_id);
	if (t == tb_switch_struct) {
		switch (off) {
		case offsetof(struct tb_switch, quirks):
			end = offsetofend(struct tb_switch, quirks);
			break;
		case offsetof(struct tb_switch, data_path):
			end = offsetofend(struct tb_switch, data_path);
			break;
		case offsetof(struct tb_switch, max_usb3_gx_credits):
			end = offsetofend(struct tb_switch, max_usb3_gx_credits);
			break;
		case offsetof(struct tb_switch, min_dp_aux_credits):
			end = offsetofend(struct tb_switch, min_dp_aux_credits);
			break;
		case offsetof(struct tb_switch, min_dp_main_credits):
			end = offsetofend(struct tb_switch, min_dp_main_credits);
			break;
		case offsetof(struct tb_switch, max_pcie_credits):
			end = offsetofend(struct tb_switch, max_pcie_credits);
			break;
		case offsetof(struct tb_switch, max_dma_credits):
			end = offsetofend(struct tb_switch, max_dma_credits);
			break;
		case offsetof(struct tb_switch, max_usb3_gt_credits):
			end = offsetofend(struct tb_switch, max_usb3_gt_credits);
			break;
		default:
			bpf_log(log, "no write support for tb_switch at %d\n", off);
			return -EACCES;
		}
	} else if (t == tb_port_struct) {
		switch (off) {
		case offsetof(struct tb_port, embedded):
			end = offsetofend(struct tb_port, embedded);
			break;
		case offsetof(struct tb_port, shared_buffering):
			end = offsetofend(struct tb_port, shared_buffering);
			break;
		case offsetof(struct tb_port, max_bw):
			end = offsetofend(struct tb_port, max_bw);
			break;
		case offsetof(struct tb_port, order):
			end = offsetofend(struct tb_port, order);
			break;
		case offsetof(struct tb_port, power_rank):
			end = offsetofend(struct tb_port, power_rank);
			break;
		case offsetof(struct tb_port, performance_rank):
			end = offsetofend(struct tb_port, performance_rank);
			break;
		default:
			bpf_log(log, "no write support for tb_port at %d\n", off);
			return -EACCES;
		}
	} else {
		bpf_log(log, "only read is supported\n");
		return -EACCES;
	}

	if (off + size > end) {
		bpf_log(log, "write access at %d with size %d exceeds struct size\n",
			off, size);
		return -EACCES;
	}

	return 0;
}

static const struct bpf_verifier_ops tb_bpf_verifier_ops = {
	.get_func_proto = bpf_base_func_proto,
	.is_valid_access = tb_bpf_is_valid_access,
	.btf_struct_access = tb_bpf_ops_btf_struct_access,
};

static int tb_bpf_ops_init(struct btf *btf)
{
	struct btf *btf_p;
	s32 type_id;

	type_id = bpf_find_btf_id("tb_switch", BTF_KIND_STRUCT, &btf_p);
	if (type_id < 0)
		return -EINVAL;
	tb_switch_struct = btf_type_by_id(btf_p, type_id);

	type_id = bpf_find_btf_id("tb_port", BTF_KIND_STRUCT, &btf_p);
	if (type_id < 0)
		return -EINVAL;
	tb_port_struct = btf_type_by_id(btf_p, type_id);

	return 0;
}

static int tb_bpf_ops_init_member(const struct btf_type *t,
				  const struct btf_member *member,
				  void *kdata, const void *udata)
{
	const struct tb_bpf_ops *utb_bpf_ops;
	struct tb_bpf_ops *ktb_bpf_ops;
	u32 moff;

	utb_bpf_ops = udata;
	ktb_bpf_ops = kdata;

	moff = __btf_member_bit_offset(t, member) / 8;
	switch (moff) {
	case offsetof(struct tb_bpf_ops, vendor):
		ktb_bpf_ops->vendor = utb_bpf_ops->vendor;
		return 1;
	case offsetof(struct tb_bpf_ops, device):
		ktb_bpf_ops->device = utb_bpf_ops->device;
		return 1;
	}

	return 0;
}

static void
tb_bpf_switch_run_one_fixup(struct tb_switch *sw, struct tb_bpf_ops *ops)
{
	if (ops->vendor != 0 && ops->vendor != sw->vendor)
		return;
	if (ops->device != 0 && ops->device != sw->device)
		return;
	if (ops->switch_fixup) {
		tb_sw_dbg(sw, "BPF: calling router fixup hook\n");
		ops->switch_fixup(sw);
	}
	if (ops->port_fixup) {
		int i;

		for (i = 0; i <= sw->config.max_port_number; i++) {
			struct tb_port *port = &sw->ports[i];

			tb_port_dbg(port, "BPF: calling adapter fixup\n");
			ops->port_fixup(&sw->ports[i]);
		}
	}
}

static int apply_fixup(struct device *dev, void *data)
{
	struct tb_bpf_ops *ops = data;
	struct tb_switch *sw;

	sw = tb_to_switch(dev);
	if (sw && !tb_switch_is_icm(sw)) {
		guard(mutex)(&sw->tb->lock);
		tb_bpf_switch_run_one_fixup(sw, ops);
	}

	return 0;
}

static int tb_bpf_ops_reg(void *kdata, struct bpf_link *link)
{
	struct tb_bpf_ops *ops = kdata;

	scoped_guard(mutex, &tb_bpf_ops_list_lock)
		list_add_tail(&ops->list, &tb_bpf_ops_list);

	/* Apply it for the existing routers */
	bus_for_each_dev(&tb_bus_type, NULL, ops, apply_fixup);
	return 0;
}

static void tb_bpf_ops_unreg(void *kdata, struct bpf_link *link)
{
	struct tb_bpf_ops *ops = kdata;

	guard(mutex)(&tb_bpf_ops_list_lock);
	list_del(&ops->list);
}

/**
 * tb_bpf_switch_fixup() - Call BPF programs to perform any fixups
 * @sw: Router to call the hooks
 *
 * This calls into all the registered BPF programs to perform potential
 * fixups for any router and adapter setting we read from the hardware
 * and DROM.
 */
void tb_bpf_switch_fixup(struct tb_switch *sw)
{
	struct tb_bpf_ops *ops;

	if (tb_switch_is_icm(sw))
		return;

	guard(mutex)(&tb_bpf_ops_list_lock);
	list_for_each_entry(ops, &tb_bpf_ops_list, list)
		tb_bpf_switch_run_one_fixup(sw, ops);
}

/**
 * tb_bpf_switch_clx_preference() - Check if CLx should be enabled for router
 * @sw: Router whose CLx is to be enabled
 *
 * Calls into BPF to figure out which CL-states should be enabled for
 * given router. Userspace is responsible for making sure the returned
 * mask is valid.
 *
 * Return:
 * * %0 - Do not enable CLx for the router at all
 * * >%0 - Enable CLx using this value as %TB_CL* mask
 * * <%0 - Kernel decides
 */
int tb_bpf_switch_clx_preference(const struct tb_switch *sw)
{
	struct tb_bpf_ops *ops;

	guard(mutex)(&tb_bpf_ops_list_lock);
	list_for_each_entry(ops, &tb_bpf_ops_list, list) {
		if (ops->clx_preference) {
			int ret;

			tb_sw_dbg(sw, "BPF: calling CLx preference\n");
			ret = ops->clx_preference(sw);
			if (ret >= 0)
				return ret & (TB_CL2 | TB_CL1 | TB_CL0S);
		}
	}

	return -EOPNOTSUPP;
}

/**
 * tb_bpf_tunnel_preference() - Determine if given adapter pair is preferred
 * @src: Source adapter
 * @dst: Destination adapter
 *
 * Calls into BPF to figure out whether we should create a tunnel
 * between @src and @dst.
 *
 * Return:
 * * %0 - If this @src should not be used with @dst.
 * * %1 - If this @src should be used with @dst.
 * * %-EOPNOTSUPP - Don't care.
 */
int tb_bpf_tunnel_preference(const struct tb_port *src,
			     const struct tb_port *dst)
{
	const struct tb *tb = src->sw->tb;
	struct tb_bpf_ops *ops;

	guard(mutex)(&tb_bpf_ops_list_lock);
	list_for_each_entry(ops, &tb_bpf_ops_list, list) {
		if (ops->tunnel_preference) {
			int ret;

			/*
			 * If any of the programs returns something other
			 * than -EOPNOTSUPP, stop here.
			 */
			tb_dbg(tb, "BPF: calling tunnel preference\n");
			ret = ops->tunnel_preference(src, dst);
			if (ret != -EOPNOTSUPP)
				return ret;
		}
	}

	return -EOPNOTSUPP;
}

/**
 * tb_bpf_counter_preference() - Determine if packets of a path are counted
 * @src: Source adapter of the path
 * @src_hopid: HopID the packets have when they come to @src
 * @dst: Destination adapter of the path
 * @dst_hopid: HopID the packets have when they go out from @dst
 *
 * Calls into BPF to figure out whether the path between @src and @dst
 * should use counters. There is a limited number of them so by default
 * paths are not counted.
 *
 * Return:
 * * %0 - Do not count.
 * * %1 - Count if there are counters available.
 * * %-EOPNOTSUPP - Don't care, not counted.
 */
int tb_bpf_counter_preference(const struct tb_port *src, int src_hopid,
			      const struct tb_port *dst, int dst_hopid)
{
	const struct tb *tb = src->sw->tb;
	struct tb_bpf_ops *ops;

	guard(mutex)(&tb_bpf_ops_list_lock);
	list_for_each_entry(ops, &tb_bpf_ops_list, list) {
		if (ops->counter_preference) {
			int ret;

			tb_dbg(tb, "BPF: calling counter preference\n");
			ret = ops->counter_preference(src, src_hopid, dst, dst_hopid);
			if (ret != -EOPNOTSUPP)
				return ret;
		}
	}

	return -EOPNOTSUPP;
}

static struct bpf_struct_ops tb_bpf_ops = {
	.verifier_ops = &tb_bpf_verifier_ops,
	.init = tb_bpf_ops_init,
	.init_member = tb_bpf_ops_init_member,
	.reg = tb_bpf_ops_reg,
	.unreg = tb_bpf_ops_unreg,
	.name = "tb_bpf_ops",
	.cfi_stubs = &__tb_bpf_ops,
	.owner = THIS_MODULE,
};

int tb_bpf_init(void)
{
	return register_bpf_struct_ops(&tb_bpf_ops, tb_bpf_ops);
}
