// SPDX-License-Identifier: GPL-2.0 OR MIT
//
// fleet-gateway XDP guard: drops packets before the kernel's network stack
// sees them (the approach of Cloudflare's L4Drop), in this order:
//
//   1. sources in allow_v4/allow_v6 (trusted proxies, operators) pass;
//   2. sources in deny_v4/deny_v6 (the gateway's bans, block lists) are
//      dropped;
//   3. TCP SYNs over each source's rate are dropped (IPv6 counted per /64);
//      a token bucket (GCRA) per source, in an LRU table.
//
// Everything else passes: the program only ever removes traffic that the
// gateway would refuse anyway, or a flood of new connections from one
// source. The loader (`fleet-gateway xdp`) fills the tables.
//
// Self-contained (no kernel or libbpf headers): build with
//   clang -O2 -g -target bpfel -c xdp_guard.c -o xdp_guard.o

typedef unsigned char __u8;
typedef unsigned short __u16;
typedef unsigned int __u32;
typedef unsigned long long __u64;

#define SEC(name) __attribute__((section(name), used))
#define __uint(name, val) int (*name)[val]
#define __type(name, val) typeof(val) *name
#define htons(x) __builtin_bswap16(x)

enum {
	BPF_MAP_TYPE_ARRAY = 2,
	BPF_MAP_TYPE_PERCPU_ARRAY = 6,
	BPF_MAP_TYPE_LRU_HASH = 9,
	BPF_MAP_TYPE_LPM_TRIE = 11,
};
#define BPF_F_NO_PREALLOC 1
#define BPF_ANY 0

enum xdp_action { XDP_ABORTED = 0, XDP_DROP, XDP_PASS };

struct xdp_md {
	__u32 data;
	__u32 data_end;
	__u32 data_meta;
	__u32 ingress_ifindex;
	__u32 rx_queue_index;
	__u32 egress_ifindex;
};

static void *(*bpf_map_lookup_elem)(void *map, const void *key) = (void *)1;
static long (*bpf_map_update_elem)(void *map, const void *key, const void *value, __u64 flags) = (void *)2;
static __u64 (*bpf_ktime_get_ns)(void) = (void *)5;

struct ethhdr {
	__u8 dst[6];
	__u8 src[6];
	__u16 proto;
};

struct vlanhdr {
	__u16 tci;
	__u16 proto;
};

struct iphdr {
	__u8 ver_ihl;
	__u8 tos;
	__u16 tot_len;
	__u16 id;
	__u16 frag_off;
	__u8 ttl;
	__u8 protocol;
	__u16 check;
	__u32 saddr;
	__u32 daddr;
};

struct ipv6hdr {
	__u8 vtc_flow[4];
	__u16 payload_len;
	__u8 nexthdr;
	__u8 hop_limit;
	__u8 saddr[16];
	__u8 daddr[16];
};

/* LPM keys: prefix length, then the address in network order. */
struct lpm4 {
	__u32 prefixlen;
	__u8 addr[4];
};

struct lpm6 {
	__u32 prefixlen;
	__u8 addr[16];
};

/* A source for rate limiting: IPv4 address, or IPv6 /64. */
struct source {
	__u32 family;
	__u8 addr[16];
};

struct config {
	/* Nanoseconds between SYNs at the allowed rate; 0 disables the limit. */
	__u64 syn_interval_ns;
	/* How far ahead of the rate a source may run (the burst). */
	__u64 syn_tolerance_ns;
};

enum {
	STAT_PASSED,
	STAT_ALLOWED,
	STAT_DENIED,
	STAT_SYN_LIMITED,
	STAT_SYN,
	STAT_COUNT,
};

struct {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__uint(max_entries, 262144);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, struct lpm4);
	__type(value, __u8);
} deny_v4 SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__uint(max_entries, 262144);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, struct lpm6);
	__type(value, __u8);
} deny_v6 SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__uint(max_entries, 16384);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, struct lpm4);
	__type(value, __u8);
} allow_v4 SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__uint(max_entries, 16384);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, struct lpm6);
	__type(value, __u8);
} allow_v6 SEC(".maps");

/* Per source: the theoretical arrival time of its next SYN (GCRA). */
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 1048576);
	__type(key, struct source);
	__type(value, __u64);
} syn_rate SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct config);
} settings SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, STAT_COUNT);
	__type(key, __u32);
	__type(value, __u64);
} stats SEC(".maps");

static __attribute__((always_inline)) int count(__u32 stat, int action)
{
	__u64 *n = bpf_map_lookup_elem(&stats, &stat);
	if (n)
		*n += 1;
	return action;
}

/* GCRA: pass the SYN unless the source is more than the burst ahead. */
static __attribute__((always_inline)) int limit_syn(struct source *src)
{
	__u32 zero = 0;
	struct config *cfg = bpf_map_lookup_elem(&settings, &zero);
	count(STAT_SYN, 0);
	if (!cfg || !cfg->syn_interval_ns)
		return count(STAT_PASSED, XDP_PASS);
	__u64 now = bpf_ktime_get_ns();
	__u64 *tat = bpf_map_lookup_elem(&syn_rate, src);
	if (!tat) {
		__u64 next = now + cfg->syn_interval_ns;
		bpf_map_update_elem(&syn_rate, src, &next, BPF_ANY);
		return count(STAT_PASSED, XDP_PASS);
	}
	__u64 t = *tat > now ? *tat : now;
	if (t - now > cfg->syn_tolerance_ns)
		return count(STAT_SYN_LIMITED, XDP_DROP);
	/* Racing CPUs may both pass one SYN: the limit is approximate. */
	*tat = t + cfg->syn_interval_ns;
	return count(STAT_PASSED, XDP_PASS);
}

static __attribute__((always_inline)) int is_syn(void *tcp, void *end)
{
	/* Flags are byte 13 of the TCP header: SYN set, ACK clear. */
	__u8 *flags = (__u8 *)tcp + 13;
	if ((void *)(flags + 1) > end)
		return 0;
	return (*flags & 0x12) == 0x02;
}

SEC("xdp")
int xdp_guard(struct xdp_md *ctx)
{
	void *data = (void *)(long)ctx->data;
	void *end = (void *)(long)ctx->data_end;
	struct ethhdr *eth = data;
	if ((void *)(eth + 1) > end)
		return XDP_PASS;
	__u16 proto = eth->proto;
	void *l3 = eth + 1;
	if (proto == htons(0x8100) || proto == htons(0x88a8)) {
		struct vlanhdr *vlan = l3;
		if ((void *)(vlan + 1) > end)
			return XDP_PASS;
		proto = vlan->proto;
		l3 = vlan + 1;
	}

	struct source src = {};
	if (proto == htons(0x0800)) {
		struct iphdr *ip = l3;
		if ((void *)(ip + 1) > end)
			return XDP_PASS;
		struct lpm4 key = { .prefixlen = 32 };
		__builtin_memcpy(key.addr, &ip->saddr, 4);
		if (bpf_map_lookup_elem(&allow_v4, &key))
			return count(STAT_ALLOWED, XDP_PASS);
		if (bpf_map_lookup_elem(&deny_v4, &key))
			return count(STAT_DENIED, XDP_DROP);
		/* TCP, and not a later fragment (which has no TCP header). */
		if (ip->protocol != 6 || (ip->frag_off & htons(0x1fff)))
			return count(STAT_PASSED, XDP_PASS);
		__u32 ihl = (ip->ver_ihl & 0x0f) * 4;
		if (ihl < 20)
			return XDP_PASS;
		void *tcp = l3 + ihl;
		if (!is_syn(tcp, end))
			return count(STAT_PASSED, XDP_PASS);
		src.family = 4;
		__builtin_memcpy(src.addr, &ip->saddr, 4);
		return limit_syn(&src);
	}
	if (proto == htons(0x86dd)) {
		struct ipv6hdr *ip6 = l3;
		if ((void *)(ip6 + 1) > end)
			return XDP_PASS;
		struct lpm6 key = { .prefixlen = 128 };
		__builtin_memcpy(key.addr, ip6->saddr, 16);
		if (bpf_map_lookup_elem(&allow_v6, &key))
			return count(STAT_ALLOWED, XDP_PASS);
		if (bpf_map_lookup_elem(&deny_v6, &key))
			return count(STAT_DENIED, XDP_DROP);
		/* TCP directly after the fixed header (extension headers pass). */
		if (ip6->nexthdr != 6 || !is_syn(ip6 + 1, end))
			return count(STAT_PASSED, XDP_PASS);
		src.family = 6;
		__builtin_memcpy(src.addr, ip6->saddr, 8);
		return limit_syn(&src);
	}
	return count(STAT_PASSED, XDP_PASS);
}

char _license[] SEC("license") = "Dual MIT/GPL";
