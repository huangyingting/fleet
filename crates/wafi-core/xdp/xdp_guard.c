// SPDX-License-Identifier: GPL-2.0 OR MIT
//
// wafi-gateway XDP guard: drops packets before the kernel's network stack
// sees them (the approach of Cloudflare's L4Drop), in this order:
//
//   1. sources in allow_v4/allow_v6 (trusted proxies, operators) pass;
//   2. sources in deny_v4/deny_v6 (the gateway's bans, block lists,
//      countries and networks) are dropped;
//   3. TCP SYNs to ports nothing listens on are dropped (when asked);
//   4. TCP SYNs over each source's rate are dropped (IPv6 counted per /64);
//      a token bucket (GCRA) per source, in an LRU table; sources the
//      gateway throttles (the throttles table) at their own, lower rate;
//   5. while a listener's SYN queue is full (a SYN flood, spoofed sources
//      included), SYNs are answered here with a SYN cookie of the kernel's
//      own (bpf_tcp_gen_syncookie), so the flood never reaches the stack;
//      the kernel checks the cookie in the client's ACK;
//   6. QUIC handshake packets (long header) to the HTTP/3 port over each
//      source's rate are dropped;
//   7. UDP datagrams to the UDP proxies' ports (udp_ports) over each
//      source's rate are dropped.
//
// Everything else passes: the program only ever removes traffic that the
// gateway would refuse anyway, or a flood from one source, or answers a
// SYN as the kernel would. The loader (`wafi-gateway xdp`) fills the
// tables.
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
	BPF_MAP_TYPE_HASH = 1,
	BPF_MAP_TYPE_ARRAY = 2,
	BPF_MAP_TYPE_PERCPU_ARRAY = 6,
	BPF_MAP_TYPE_LRU_HASH = 9,
	BPF_MAP_TYPE_LPM_TRIE = 11,
};
#define BPF_F_NO_PREALLOC 1
#define BPF_ANY 0

enum xdp_action { XDP_ABORTED = 0, XDP_DROP, XDP_PASS, XDP_TX };

struct xdp_md {
	__u32 data;
	__u32 data_end;
	__u32 data_meta;
	__u32 ingress_ifindex;
	__u32 rx_queue_index;
	__u32 egress_ifindex;
};

struct bpf_sock;

/* A connection as the socket lookup takes it (the packet's addresses). */
struct bpf_sock_tuple {
	union {
		struct {
			__u32 saddr;
			__u32 daddr;
			__u16 sport;
			__u16 dport;
		} ipv4;
		struct {
			__u32 saddr[4];
			__u32 daddr[4];
			__u16 sport;
			__u16 dport;
		} ipv6;
	};
};

static void *(*bpf_map_lookup_elem)(void *map, const void *key) = (void *)1;
static long (*bpf_map_update_elem)(void *map, const void *key, const void *value, __u64 flags) = (void *)2;
static __u64 (*bpf_ktime_get_ns)(void) = (void *)5;
static long long (*bpf_csum_diff)(__u32 *from, __u32 from_size, __u32 *to, __u32 to_size, __u32 seed) = (void *)28;
static long (*bpf_xdp_adjust_tail)(struct xdp_md *ctx, int delta) = (void *)65;
static long (*bpf_sk_release)(void *sock) = (void *)86;
static struct bpf_sock *(*bpf_skc_lookup_tcp)(void *ctx, struct bpf_sock_tuple *tuple, __u32 tuple_size, __u64 netns, __u64 flags) = (void *)99;
static long long (*bpf_tcp_gen_syncookie)(void *sk, void *iph, __u32 iph_len, void *th, __u32 th_len) = (void *)110;

#define BPF_F_CURRENT_NETNS (-1L)
#define htonl(x) __builtin_bswap32(x)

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

struct tcphdr {
	__u16 source;
	__u16 dest;
	__u32 seq;
	__u32 ack_seq;
	__u8 doff_res; /* data offset (words) << 4 */
	__u8 flags;
	__u16 window;
	__u16 check;
	__u16 urg_ptr;
};

struct udphdr {
	__u16 source;
	__u16 dest;
	__u16 len;
	__u16 check;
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
	/* Drop SYNs to ports not marked in open_ports. */
	__u64 drop_closed_ports;
	/* Answer SYNs with cookies while the listener's queue is full. */
	__u64 syn_cookies;
	/* The HTTP/3 (UDP) port, network order; 0: none. */
	__u64 quic_port;
	/* QUIC handshake packets per source, as for SYNs. */
	__u64 quic_interval_ns;
	__u64 quic_tolerance_ns;
	/* Datagrams per source to the UDP proxies' ports; 0 disables. */
	__u64 udp_interval_ns;
	__u64 udp_tolerance_ns;
};

enum {
	STAT_PASSED,
	STAT_ALLOWED,
	STAT_DENIED,
	STAT_SYN_LIMITED,
	STAT_SYN,
	STAT_CLOSED_PORT,
	STAT_SYN_COOKIE,
	STAT_QUIC_LIMITED,
	STAT_THROTTLED,
	STAT_UDP_LIMITED,
	STAT_COUNT,
};

/* A throttled source's own SYN rate. */
struct throttle {
	__u64 interval_ns;
	__u64 tolerance_ns;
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

/* Sources the gateway throttles (its reputation ladder, operators). */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 65536);
	__type(key, struct source);
	__type(value, struct throttle);
} throttles SEC(".maps");

/* The same for QUIC handshake packets. */
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 262144);
	__type(key, struct source);
	__type(value, __u64);
} quic_rate SEC(".maps");

/* Per source: datagrams to the UDP proxies' ports (GCRA). */
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 262144);
	__type(key, struct source);
	__type(value, __u64);
} udp_rate SEC(".maps");

/* UDP ports of the gateway's UDP proxies (host order index). */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 65536);
	__type(key, __u32);
	__type(value, __u8);
} udp_ports SEC(".maps");

/* TCP ports something listens on (host order index), for
 * drop_closed_ports. */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 65536);
	__type(key, __u32);
	__type(value, __u8);
} open_ports SEC(".maps");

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

static __attribute__((always_inline)) struct config *config(void)
{
	__u32 zero = 0;
	return bpf_map_lookup_elem(&settings, &zero);
}

/* GCRA: whether the source is within its rate (and the burst). Racing
 * CPUs may both pass one packet: the limit is approximate. */
static __attribute__((always_inline)) int within_rate(void *table, struct source *src, __u64 interval, __u64 tolerance)
{
	if (!interval)
		return 1;
	__u64 now = bpf_ktime_get_ns();
	__u64 *tat = bpf_map_lookup_elem(table, src);
	if (!tat) {
		__u64 next = now + interval;
		bpf_map_update_elem(table, src, &next, BPF_ANY);
		return 1;
	}
	__u64 t = *tat > now ? *tat : now;
	if (t - now > tolerance)
		return 0;
	*tat = t + interval;
	return 1;
}

/* A SYN against its source's rate: a throttled source's own, or the
 * global one. STAT_PASSED when within it, else the counter to drop with. */
static __attribute__((always_inline)) __u32 syn_rate_check(struct source *src, struct config *cfg)
{
	struct throttle *t = bpf_map_lookup_elem(&throttles, src);
	if (t)
		return within_rate(&syn_rate, src, t->interval_ns, t->tolerance_ns) ? STAT_PASSED : STAT_THROTTLED;
	return within_rate(&syn_rate, src, cfg->syn_interval_ns, cfg->syn_tolerance_ns) ? STAT_PASSED : STAT_SYN_LIMITED;
}

static __attribute__((always_inline)) int is_syn(void *tcp, void *end)
{
	/* Flags are byte 13 of the TCP header: SYN set, ACK clear. */
	__u8 *flags = (__u8 *)tcp + 13;
	if ((void *)(flags + 1) > end)
		return 0;
	return (*flags & 0x12) == 0x02;
}

static __attribute__((always_inline)) __u16 fold(__u64 sum)
{
	sum = (sum & 0xffff) + (sum >> 16);
	sum = (sum & 0xffff) + (sum >> 16);
	sum = (sum & 0xffff) + (sum >> 16);
	return ~sum & 0xffff;
}

/* The answer to a SYN: its own packet turned around, MSS the only option
 * (the cookie encodes it; without timestamps the kernel takes no window
 * scaling or SACK for the connection, and so the window needs no
 * agreement). `hlen`: Ethernet (and VLAN) header; `l3`: IP header size. */
struct reply {
	__u32 cookie;
	__u16 mss;
	__u32 seq; /* the client's, host order */
	__u16 sport, dport;
	int with_mss;
};

static __attribute__((always_inline)) void tcp_reply(struct tcphdr *tcp, struct reply *r)
{
	tcp->source = r->dport;
	tcp->dest = r->sport;
	tcp->seq = htonl(r->cookie);
	tcp->ack_seq = htonl(r->seq + 1);
	tcp->doff_res = (r->with_mss ? 6 : 5) << 4;
	tcp->flags = 0x12; /* SYN, ACK */
	tcp->window = htons(65535);
	tcp->check = 0;
	tcp->urg_ptr = 0;
	if (r->with_mss) {
		__u8 *opt = (__u8 *)(tcp + 1);
		opt[0] = 2;
		opt[1] = 4;
		opt[2] = r->mss >> 8;
		opt[3] = r->mss & 0xff;
	}
}

/* A cookie for a SYN whose TCP header is `len` bytes: the length a
 * constant the verifier can check against the packet. */
#define COOKIE_FOR(len)                                                     \
	case len:                                                           \
		if ((void *)tcp + len > end)                                \
			made = -1;                                          \
		else                                                        \
			made = bpf_tcp_gen_syncookie(sk, ip, sizeof(*ip), tcp, len); \
		break;

static __attribute__((always_inline)) void swap_mac(struct ethhdr *eth)
{
	__u8 mac[6];
	__builtin_memcpy(mac, eth->dst, 6);
	__builtin_memcpy(eth->dst, eth->src, 6);
	__builtin_memcpy(eth->src, mac, 6);
}

/* SYN cookie for an IPv4 SYN (no IP options), sent back from here; or -1
 * to let the SYN go on (no listener, no flood, anything unusual). */
static __attribute__((always_inline)) int cookie4(struct xdp_md *ctx, __u32 hlen)
{
	void *data = (void *)(long)ctx->data;
	void *end = (void *)(long)ctx->data_end;
	if (hlen > 18)
		return -1;
	struct iphdr *ip = data + hlen;
	if ((void *)(ip + 1) > end || ip->ver_ihl != 0x45)
		return -1;
	struct tcphdr *tcp = (void *)(ip + 1);
	if ((void *)(tcp + 1) > end)
		return -1;
	__u32 th_len = (tcp->doff_res >> 4) * 4;
	if (th_len < 20 || th_len > 60)
		return -1;
	struct bpf_sock_tuple tuple = {};
	tuple.ipv4.saddr = ip->saddr;
	tuple.ipv4.daddr = ip->daddr;
	tuple.ipv4.sport = tcp->source;
	tuple.ipv4.dport = tcp->dest;
	struct bpf_sock *sk = bpf_skc_lookup_tcp(ctx, &tuple, sizeof(tuple.ipv4), BPF_F_CURRENT_NETNS, 0);
	if (!sk)
		return -1;
	long long made = -1;
	switch (th_len) {
		COOKIE_FOR(20)
		COOKIE_FOR(24)
		COOKIE_FOR(28)
		COOKIE_FOR(32)
		COOKIE_FOR(36)
		COOKIE_FOR(40)
		COOKIE_FOR(44)
		COOKIE_FOR(48)
		COOKIE_FOR(52)
		COOKIE_FOR(56)
		COOKIE_FOR(60)
	}
	bpf_sk_release(sk);
	/* No flood (the queue has room), or not a listener: the kernel. */
	if (made < 0)
		return -1;
	struct reply r = {
		.cookie = (__u32)made,
		.mss = (__u16)(made >> 32),
		.seq = __builtin_bswap32(tcp->seq),
		.sport = tcp->source,
		.dport = tcp->dest,
		.with_mss = th_len >= 24,
	};
	__u32 saddr = ip->saddr, daddr = ip->daddr;
	__u32 tcp_len = r.with_mss ? 24 : 20;
	int delta = (int)(hlen + 20 + tcp_len) - (int)(end - data);
	if (delta > 0 || bpf_xdp_adjust_tail(ctx, delta))
		return -1;
	data = (void *)(long)ctx->data;
	end = (void *)(long)ctx->data_end;
	struct ethhdr *eth = data;
	if ((void *)(eth + 1) > end)
		return XDP_DROP;
	ip = data + hlen;
	tcp = (void *)(ip + 1);
	if ((void *)tcp + 24 > end && r.with_mss)
		return XDP_DROP;
	if ((void *)(tcp + 1) > end)
		return XDP_DROP;
	swap_mac(eth);
	ip->tos = 0;
	ip->tot_len = htons(20 + tcp_len);
	ip->id = 0;
	ip->frag_off = htons(0x4000);
	ip->ttl = 64;
	ip->protocol = 6;
	ip->saddr = daddr;
	ip->daddr = saddr;
	ip->check = 0;
	ip->check = fold(bpf_csum_diff(0, 0, (__u32 *)ip, 20, 0));
	tcp_reply(tcp, &r);
	struct {
		__u32 saddr, daddr;
		__u8 zero, protocol;
		__u16 len;
	} pseudo = { daddr, saddr, 0, 6, htons(tcp_len) };
	__u64 sum = bpf_csum_diff(0, 0, (__u32 *)&pseudo, sizeof(pseudo), 0);
	if (r.with_mss)
		sum = bpf_csum_diff(0, 0, (__u32 *)tcp, 24, sum);
	else
		sum = bpf_csum_diff(0, 0, (__u32 *)tcp, 20, sum);
	tcp->check = fold(sum);
	return XDP_TX;
}

/* The same for IPv6 (no extension headers). */
static __attribute__((always_inline)) int cookie6(struct xdp_md *ctx, __u32 hlen)
{
	void *data = (void *)(long)ctx->data;
	void *end = (void *)(long)ctx->data_end;
	if (hlen > 18)
		return -1;
	struct ipv6hdr *ip6 = data + hlen;
	if ((void *)(ip6 + 1) > end || ip6->nexthdr != 6)
		return -1;
	struct tcphdr *tcp = (void *)(ip6 + 1);
	if ((void *)(tcp + 1) > end)
		return -1;
	__u32 th_len = (tcp->doff_res >> 4) * 4;
	if (th_len < 20 || th_len > 60)
		return -1;
	struct bpf_sock_tuple tuple = {};
	__builtin_memcpy(tuple.ipv6.saddr, ip6->saddr, 16);
	__builtin_memcpy(tuple.ipv6.daddr, ip6->daddr, 16);
	tuple.ipv6.sport = tcp->source;
	tuple.ipv6.dport = tcp->dest;
	struct bpf_sock *sk = bpf_skc_lookup_tcp(ctx, &tuple, sizeof(tuple.ipv6), BPF_F_CURRENT_NETNS, 0);
	if (!sk)
		return -1;
	struct ipv6hdr *ip = ip6;
	long long made = -1;
	switch (th_len) {
		COOKIE_FOR(20)
		COOKIE_FOR(24)
		COOKIE_FOR(28)
		COOKIE_FOR(32)
		COOKIE_FOR(36)
		COOKIE_FOR(40)
		COOKIE_FOR(44)
		COOKIE_FOR(48)
		COOKIE_FOR(52)
		COOKIE_FOR(56)
		COOKIE_FOR(60)
	}
	bpf_sk_release(sk);
	if (made < 0)
		return -1;
	struct reply r = {
		.cookie = (__u32)made,
		.mss = (__u16)(made >> 32),
		.seq = __builtin_bswap32(tcp->seq),
		.sport = tcp->source,
		.dport = tcp->dest,
		.with_mss = th_len >= 24,
	};
	__u8 saddr[16], daddr[16];
	__builtin_memcpy(saddr, ip6->saddr, 16);
	__builtin_memcpy(daddr, ip6->daddr, 16);
	__u32 tcp_len = r.with_mss ? 24 : 20;
	int delta = (int)(hlen + 40 + tcp_len) - (int)(end - data);
	if (delta > 0 || bpf_xdp_adjust_tail(ctx, delta))
		return -1;
	data = (void *)(long)ctx->data;
	end = (void *)(long)ctx->data_end;
	struct ethhdr *eth = data;
	if ((void *)(eth + 1) > end)
		return XDP_DROP;
	ip6 = data + hlen;
	tcp = (void *)(ip6 + 1);
	if ((void *)tcp + 24 > end && r.with_mss)
		return XDP_DROP;
	if ((void *)(tcp + 1) > end)
		return XDP_DROP;
	swap_mac(eth);
	ip6->vtc_flow[0] = 0x60;
	ip6->vtc_flow[1] = 0;
	ip6->vtc_flow[2] = 0;
	ip6->vtc_flow[3] = 0;
	ip6->payload_len = htons(tcp_len);
	ip6->nexthdr = 6;
	ip6->hop_limit = 64;
	__builtin_memcpy(ip6->saddr, daddr, 16);
	__builtin_memcpy(ip6->daddr, saddr, 16);
	tcp_reply(tcp, &r);
	struct {
		__u8 saddr[16], daddr[16];
		__u32 len;
		__u8 zero[3], next;
	} pseudo = {};
	__builtin_memcpy(pseudo.saddr, daddr, 16);
	__builtin_memcpy(pseudo.daddr, saddr, 16);
	pseudo.len = htonl(tcp_len);
	pseudo.next = 6;
	__u64 sum = bpf_csum_diff(0, 0, (__u32 *)&pseudo, sizeof(pseudo), 0);
	if (r.with_mss)
		sum = bpf_csum_diff(0, 0, (__u32 *)tcp, 24, sum);
	else
		sum = bpf_csum_diff(0, 0, (__u32 *)tcp, 20, sum);
	tcp->check = fold(sum);
	return XDP_TX;
}

/* A SYN past the allow and deny lists: closed ports, the source's rate,
 * then (in a flood) a cookie. */
static __attribute__((always_inline)) int on_syn(struct xdp_md *ctx, struct source *src, __u16 dport, __u32 hlen, int v6)
{
	struct config *cfg = config();
	count(STAT_SYN, 0);
	if (!cfg)
		return count(STAT_PASSED, XDP_PASS);
	if (cfg->drop_closed_ports) {
		__u32 port = htons(dport);
		__u8 *open = bpf_map_lookup_elem(&open_ports, &port);
		if (!open || !*open)
			return count(STAT_CLOSED_PORT, XDP_DROP);
	}
	__u32 rate = syn_rate_check(src, cfg);
	if (rate != STAT_PASSED)
		return count(rate, XDP_DROP);
	if (cfg->syn_cookies) {
		int sent = v6 ? cookie6(ctx, hlen) : cookie4(ctx, hlen);
		if (sent >= 0)
			return count(sent == XDP_TX ? STAT_SYN_COOKIE : STAT_PASSED, sent);
	}
	return count(STAT_PASSED, XDP_PASS);
}

/* UDP to the HTTP/3 port: QUIC handshake (long header) packets over the
 * source's rate are dropped; established traffic (short header) passes. */
static __attribute__((always_inline)) int on_udp(struct source *src, struct udphdr *udp, void *end)
{
	struct config *cfg = config();
	if (!cfg)
		return count(STAT_PASSED, XDP_PASS);
	if (cfg->quic_port && udp->dest == (__u16)cfg->quic_port) {
		__u8 *first = (__u8 *)(udp + 1);
		if ((void *)(first + 1) > end || !(*first & 0x80))
			return count(STAT_PASSED, XDP_PASS);
		if (!within_rate(&quic_rate, src, cfg->quic_interval_ns, cfg->quic_tolerance_ns))
			return count(STAT_QUIC_LIMITED, XDP_DROP);
		return count(STAT_PASSED, XDP_PASS);
	}
	if (cfg->udp_interval_ns) {
		__u32 port = htons(udp->dest);
		__u8 *proxied = bpf_map_lookup_elem(&udp_ports, &port);
		if (proxied && *proxied && !within_rate(&udp_rate, src, cfg->udp_interval_ns, cfg->udp_tolerance_ns))
			return count(STAT_UDP_LIMITED, XDP_DROP);
	}
	return count(STAT_PASSED, XDP_PASS);
}

/* IPv6 extension headers that may come before TCP or UDP. */
static __attribute__((always_inline)) int is_extension(__u8 next)
{
	return next == 0 || next == 43 || next == 44 || next == 60 || next == 51 || next == 135 || next == 139 || next == 140;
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

	__u32 hlen = l3 - data;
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
		/* Not a later fragment (which has no transport header). */
		if (ip->frag_off & htons(0x1fff))
			return count(STAT_PASSED, XDP_PASS);
		__u32 ihl = (ip->ver_ihl & 0x0f) * 4;
		if (ihl < 20)
			return XDP_PASS;
		src.family = 4;
		__builtin_memcpy(src.addr, &ip->saddr, 4);
		void *l4 = l3 + ihl;
		if (ip->protocol == 17) {
			struct udphdr *udp = l4;
			if ((void *)(udp + 1) > end)
				return count(STAT_PASSED, XDP_PASS);
			return on_udp(&src, udp, end);
		}
		if (ip->protocol != 6 || !is_syn(l4, end))
			return count(STAT_PASSED, XDP_PASS);
		struct tcphdr *tcp = l4;
		if ((void *)(tcp + 1) > end)
			return count(STAT_PASSED, XDP_PASS);
		return on_syn(ctx, &src, tcp->dest, hlen, 0);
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
		src.family = 6;
		__builtin_memcpy(src.addr, ip6->saddr, 8);
		/* Past extension headers (a SYN behind them must not slip by the
		 * limits); a later fragment has no transport header. */
		__u8 next = ip6->nexthdr;
		void *l4 = ip6 + 1;
		int extensions = 0;
#pragma unroll
		for (int i = 0; i < 6; i++) {
			if (!is_extension(next))
				break;
			__u8 *ext = l4;
			if ((void *)(ext + 8) > end)
				return count(STAT_PASSED, XDP_PASS);
			if (next == 44) {
				/* Fragment: offset bits of bytes 2-3. */
				if ((ext[2] << 8 | ext[3]) & 0xfff8)
					return count(STAT_PASSED, XDP_PASS);
				next = ext[0];
				l4 = ext + 8;
			} else if (next == 51) {
				/* AH: length in 4-byte words, minus 2. */
				next = ext[0];
				l4 = ext + (ext[1] + 2) * 4;
			} else {
				next = ext[0];
				l4 = ext + (ext[1] + 1) * 8;
			}
			extensions++;
		}
		if (is_extension(next))
			/* More than six: an attack, not a client. */
			return count(STAT_DENIED, XDP_DROP);
		if (next == 17) {
			struct udphdr *udp = l4;
			if ((void *)(udp + 1) > end)
				return count(STAT_PASSED, XDP_PASS);
			return on_udp(&src, udp, end);
		}
		if (next != 6 || !is_syn(l4, end))
			return count(STAT_PASSED, XDP_PASS);
		struct tcphdr *tcp = l4;
		if ((void *)(tcp + 1) > end)
			return count(STAT_PASSED, XDP_PASS);
		/* Cookies only without extension headers. */
		if (extensions) {
			struct config *cfg = config();
			count(STAT_SYN, 0);
			if (cfg && cfg->drop_closed_ports) {
				__u32 port = htons(tcp->dest);
				__u8 *open = bpf_map_lookup_elem(&open_ports, &port);
				if (!open || !*open)
					return count(STAT_CLOSED_PORT, XDP_DROP);
			}
			if (cfg) {
				__u32 rate = syn_rate_check(&src, cfg);
				if (rate != STAT_PASSED)
					return count(rate, XDP_DROP);
			}
			return count(STAT_PASSED, XDP_PASS);
		}
		return on_syn(ctx, &src, tcp->dest, hlen, 1);
	}
	return count(STAT_PASSED, XDP_PASS);
}

char _license[] SEC("license") = "Dual MIT/GPL";
