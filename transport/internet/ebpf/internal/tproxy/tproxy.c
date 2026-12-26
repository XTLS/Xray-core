// SPDX-License-Identifier: MPL-2.0 OR GPL-2.0

//go:build ignore

#include <linux/in6.h>
#include <stdbool.h>

#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <linux/in.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/tcp.h>

#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>

// Not in headers BPF programs can include (<sys/socket.h>, net/ip.h).
#define AF_INET 2
#define AF_INET6 10
#define IP_MF 0x2000
#define IP_OFFSET 0x1FFF

// Set by Attach before loading; volatile keeps clang from inlining them.
volatile const __u16 xray_port = 12345; // host byte order
volatile const __u32 xray_mark = 1;
volatile const __u8 xray_family = 0;   // AF_INET, AF_INET6 or 0
volatile const __be32 xray_ip[4] = {}; // IPv4 in [0]
volatile const bool xray_tcp = true;
volatile const bool xray_udp = true;

enum decision {
	TO_XRAY_TCP,
	TO_XRAY_UDP,
	SKIP_MARKED,
	SKIP_OTHER_MAC,
	SKIP_NOT_TCP_UDP,
	SKIP_OTHER_NETWORK,
	SKIP_FRAGMENT,
	SKIP_LOCAL_OR_NO_ROUTE,
	SKIP_TCP_MIDSTREAM,
	FAIL_NO_LISTENER,
	FAIL_ASSIGN,
	DECISION_MAX,
};

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, DECISION_MAX);
	__type(key, enum decision);
	__type(value, __u64);
} xray_decisions SEC(".maps");

// Per-CPU counters need no atomics.
static __always_inline void count(enum decision d)
{
	__u64 *value = bpf_map_lookup_elem(&xray_decisions, &d);

	if (value) {
		(*value)++;
	}
}

static __always_inline int direct(enum decision d)
{
	count(d);
	return TCX_NEXT;
}

struct pkt {
	bool v6;
	__u8 proto;
	__u32 l4offset;
	bool fragment;
	struct bpf_sock_tuple conn;
	struct bpf_fib_lookup fib;
};

// load reads from the IP header on, so it works on L3 devices too.
static __always_inline long load(struct __sk_buff *skb, __u32 off, void *to,
				 __u32 len)
{
	return bpf_skb_load_bytes_relative(skb, off, to, len,
					   BPF_HDR_START_NET);
}

// tuple_len is computed: a stored length lost its bounds in the verifier.
static __always_inline __u32 tuple_len(struct pkt *p)
{
	return p->v6 ? sizeof(p->conn.ipv6) : sizeof(p->conn.ipv4);
}

// IPv6 extension headers are not traversed.
static __always_inline bool parse_ipv6(struct __sk_buff *skb, struct pkt *p)
{
	struct ipv6hdr ip6;
	if (load(skb, 0, &ip6, sizeof(ip6)) != 0) {
		return false;
	}
	*p = (struct pkt){
	    .v6 = true,
	    .proto = ip6.nexthdr,
	    .l4offset = sizeof(ip6),
	    .fragment = ip6.nexthdr == IPPROTO_FRAGMENT,
	    .fib = {.family = AF_INET6},
	};
	// Traffic class and flow label, for ip rules on dsfield.
	__builtin_memcpy(&p->fib.flowinfo, &ip6, sizeof(p->fib.flowinfo));
	p->fib.flowinfo &= bpf_htonl(0x0FFFFFFF);
	__builtin_memcpy(p->conn.ipv6.saddr, &ip6.saddr, sizeof(ip6.saddr));
	__builtin_memcpy(p->conn.ipv6.daddr, &ip6.daddr, sizeof(ip6.daddr));
	__builtin_memcpy(p->fib.ipv6_src, &ip6.saddr, sizeof(ip6.saddr));
	__builtin_memcpy(p->fib.ipv6_dst, &ip6.daddr, sizeof(ip6.daddr));
	return true;
}

static __always_inline bool parse_ipv4(struct __sk_buff *skb, struct pkt *p)
{
	struct iphdr ip;
	if (load(skb, 0, &ip, sizeof(ip)) != 0) {
		return false;
	}

	if (ip.ihl < 5) {
		return false;
	}

	*p = (struct pkt){
	    .proto = ip.protocol,
	    .l4offset = ip.ihl * 4,
	    .fragment = ip.frag_off & bpf_htons(IP_MF | IP_OFFSET),
	    .conn.ipv4 =
		{
		    .saddr = ip.saddr,
		    .daddr = ip.daddr,
		},
	    .fib =
		{
		    .family = AF_INET,
		    .tos = ip.tos,
		    .ipv4_src = ip.saddr,
		    .ipv4_dst = ip.daddr,
		},
	};

	return true;
}
