//go:build ignore

#include "common.h"
#include "mup_abi.h"
#include "parse.h"
#include "rewrite.h"

char __license[] SEC("license") = "GPL";

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	MUP_PINNED;
	__type(key, __u32);
	__type(value, struct client_config_v1);
} client_config SEC(".maps");

/* path_groups holds the group of each client node, by node ID. */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, MUP_MAX_NODES);
	MUP_PINNED;
	__type(key, __u32);
	__type(value, struct path_group_v1);
} path_groups SEC(".maps");

/*
 * client_listeners holds the listen addresses of the client and their nodes.
 * A peer packet takes the entry of its destination address and port, or else
 * the entry of address 0 and the port.
 */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 16);
	MUP_PINNED;
	__type(key, struct client_listener_key_v1);
	__type(value, struct client_listener_v1);
} client_listeners SEC(".maps");

/*
 * router_keys holds the router key slots. Each slot has one key and the node
 * ID of its server, and a node can have several slots.
 */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, MUP_MAX_ROUTER_KEYS);
	MUP_PINNED;
	__type(key, __u32);
	__type(value, struct router_key_v1);
} router_keys SEC(".maps");

/*
 * router_index_node maps the sender index of a handshake response that a node
 * sent to a peer on a routed listener to the node ID. The later transport
 * packets of the peer carry that index as their receiver index, so a peer
 * that moves to a new endpoint still reaches its node. An idle index leaves
 * it in time.
 */
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 4096);
	MUP_PINNED;
	__type(key, __u32);
	__type(value, __u32);
} router_index_node SEC(".maps");

/* router_bridges holds the router bridge of each node, by node ID. */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, MUP_MAX_NODES);
	MUP_PINNED;
	__type(key, __u32);
	__type(value, struct router_bridge_v1);
} router_bridges SEC(".maps");

/*
 * router_bridge_by_target maps the target of each router bridge to its node
 * ID, so a reply of the target finds its bridge. Go keeps it in step with
 * router_bridges.
 */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, MUP_MAX_NODES);
	MUP_PINNED;
	__type(key, struct router_bridge_key_v1);
	__type(value, __u32);
} router_bridge_by_target SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	MUP_PINNED;
	__type(key, __u32);
	__type(value, struct server_config_v1);
} server_config SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	MUP_PINNED;
	__type(key, __u32);
	__type(value, struct server_ports_v1);
} server_ports SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	MUP_PINNED;
	__type(key, __u32);
	__type(value, struct target_ingress_v1);
} target_ingress SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4096);
	MUP_PINNED;
	__type(key, struct client_key_v1);
	__type(value, struct registration_value_v1);
} registration_by_key SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 32768);
	MUP_PINNED;
	__type(key, struct registered_path_key_v1);
	__type(value, struct registered_path_value_v1);
} registered_paths SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4096);
	MUP_PINNED;
	__type(key, struct peer_endpoint_key_v1);
	__type(value, struct peer_token_value_v1);
} client_peer_by_endpoint SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4096);
	MUP_PINNED;
	__type(key, __be32);
	__type(value, struct peer_endpoint_value_v1);
} client_endpoint_by_token SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_QUEUE);
	__uint(max_entries, 4095);
	MUP_PINNED;
	__type(value, __be32);
} free_peer_tokens SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4096);
	MUP_PINNED;
	__type(key, __be32);
	__type(value, __u32);
} client_routes_by_source SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 41000);
	MUP_PINNED;
	__type(key, struct server_route_key_v1);
	__type(value, struct server_route_value_v1);
} server_route_by_key SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 41000);
	MUP_PINNED;
	__type(key, __be16);
	__type(value, struct server_reverse_value_v1);
} server_route_by_port SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_QUEUE);
	__uint(max_entries, 41000);
	MUP_PINNED;
	__type(value, __be16);
} free_target_ports SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 8);
	MUP_PINNED;
	__type(key, __u32);
	__type(value, struct path_config_v1);
} path_config SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 8);
	MUP_PINNED;
	__type(key, __u32);
	__type(value, struct path_return_v1);
} path_returns SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 8);
	MUP_PINNED;
	__type(key, __u32);
	__type(value, struct up_reflect_v1);
} up_reflect_members SEC(".maps");

/*
 * up_reflect_flowlets holds the flowlet of each peer on each ingress reflect
 * pool with the per-packet balance mode. An idle peer leaves it in time.
 */
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 16384);
	MUP_PINNED;
	__type(key, struct up_flowlet_key_v1);
	__type(value, struct flowlet_v1);
} up_reflect_flowlets SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	MUP_PINNED;
	__type(key, __u32);
	__type(value, struct path_state_v1);
} path_state SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 256);
	MUP_PINNED;
	__type(key, struct reflector_key_v1);
	__type(value, struct reflector_pool_v1);
} reflector_pools SEC(".maps");

/*
 * reflector_flowlets holds the flowlet of each peer of a client on each return
 * pool with the per-packet balance mode: the pool of a route and the pool of a
 * down path. An idle peer leaves it in time.
 */
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 16384);
	MUP_PINNED;
	__type(key, struct reflector_flowlet_key_v1);
	__type(value, struct flowlet_v1);
} reflector_flowlets SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 16384);
	MUP_PINNED;
	__type(key, struct duplicate_key_v1);
	__type(value, __u64);
} duplicate_cache SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 8);
	MUP_PINNED;
	__type(key, __u32);
	__type(value, struct client_down_path_v1);
} client_down_paths SEC(".maps");

/* client_path_src holds the source range of each client path, by path slot. */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 8);
	MUP_PINNED;
	__type(key, __u32);
	__type(value, struct path_src_v1);
} client_path_src SEC(".maps");

/*
 * client_down_src holds the source range of each down path of the client, by
 * down path slot.
 */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 8);
	MUP_PINNED;
	__type(key, __u32);
	__type(value, struct path_src_v1);
} client_down_src SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 16384);
	MUP_PINNED;
	__type(key, struct client_duplicate_key_v1);
	__type(value, __u64);
} client_duplicate_cache SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4096);
	MUP_PINNED;
	__type(key, struct down_group_key_v1);
	__type(value, struct down_group_v1);
} server_down_groups SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 32768);
	MUP_PINNED;
	__type(key, struct down_path_key_v1);
	__type(value, struct down_path_v1);
} server_down_paths SEC(".maps");

/*
 * client_path_counters counts the data packets of the client paths. Index 0 to
 * 7 holds the packets that the client sent on each ingress path slot, and
 * index MUP_PATH_COUNTER_EGRESS_BASE plus a slot the packets that it accepted
 * from that egress path slot. The counters only grow, and Go reads their
 * differences, so a start of the daemon need not zero them.
 */
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, MUP_PATH_COUNTERS);
	MUP_PINNED;
	__type(key, __u32);
	__type(value, struct path_counter_v1);
} client_path_counters SEC(".maps");

/*
 * server_path_counters counts the data packets of each path of each client on
 * the server, in each direction. Go creates a counter when a path registers
 * and deletes it when the path goes away. The program adds only to a counter
 * that exists, so a packet never creates one.
 */
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_HASH);
	__uint(max_entries, 8192);
	MUP_PINNED;
	__type(key, struct path_counter_key_v1);
	__type(value, struct path_counter_v1);
} server_path_counters SEC(".maps");

/*
 * client_rate_buckets holds the buckets of the bandwidth limits of the client
 * path slots, at the indexes that mup_abi.h gives. Go writes the cost and the
 * burst of a bucket, and starts it over only when the limit of its slot
 * changes or a new path takes the slot.
 */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, MUP_RATE_BUCKETS);
	MUP_PINNED;
	__type(key, __u32);
	__type(value, struct rate_bucket_v1);
} client_rate_buckets SEC(".maps");

/*
 * server_rate_buckets holds the buckets of the bandwidth limits of the down
 * paths of the clients on a server. Go creates them with a path that has a
 * limit and deletes them with the path. A path without a bucket has room.
 */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 32768);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	MUP_PINNED;
	__type(key, struct rate_bucket_key_v1);
	__type(value, struct rate_bucket_v1);
} server_rate_buckets SEC(".maps");

/*
 * bridge_config holds the entries of the bridge. The port of a packet picks
 * the entry, and an entry with a zero server_ip is unused.
 */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, MUP_MAX_BRIDGES);
	MUP_PINNED;
	__type(key, __u32);
	__type(value, struct bridge_config_v1);
} bridge_config SEC(".maps");

/* bridge_addresses holds the IPv4 addresses of the bridge host. */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 64);
	MUP_PINNED;
	__type(key, __be32);
	__type(value, __u8);
} bridge_addresses SEC(".maps");

/*
 * bridge_allow holds the senders of wrapped replies of each entry: the server
 * of the entry, and the allow ranges of its configuration. The key starts with
 * the entry index, so each entry has its own senders.
 */
struct {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__uint(max_entries, 64 * MUP_MAX_BRIDGES);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	MUP_PINNED;
	__type(key, struct bridge_allow_key_v1);
	__type(value, __u8);
} bridge_allow SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, MUP_BRIDGE_COUNTERS);
	MUP_PINNED;
	__type(key, __u32);
	__type(value, __u64);
} bridge_counters SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PROG_ARRAY);
	__uint(max_entries, 3);
	MUP_PINNED;
	__type(key, __u32);
	__type(value, __u32);
} encap_programs SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, MUP_DROP_REASON_COUNT);
	MUP_PINNED;
	__type(key, __u32);
	__type(value, __u64);
} stats SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 256 * 1024);
	MUP_PINNED;
} events SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, MUP_DROP_REASON_COUNT);
	MUP_PINNED;
	__type(key, __u32);
	__type(value, struct event_limit_v1);
} event_limits SEC(".maps");

/*
 * One chunk is the largest size that bpf_csum_diff takes in one call. The
 * chunks cover a payload of 9216 bytes, more than a jumbo frame.
 */
#define MUP_CSUM_CHUNK 512
#define MUP_CSUM_CHUNKS 18

struct csum_scratch {
	__u8 bytes[MUP_CSUM_CHUNK];
};

/* The scratch buffer holds no state, so it is not pinned. */
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct csum_scratch);
} csum_scratch SEC(".maps");

/*
 * send_scratch holds the large values of a send that would not fit on the
 * stack of a function that a program calls: the FIB lookup of a clone, and
 * the key of a down path. The keys of a path counter, a bucket and a down
 * group have the same size, so they share the place of the down path key.
 * plan_members holds the member choice of a send plan, 8 bits for each path:
 * 0 for the normal member choice, or the member index plus one. It holds no
 * state, so it is not pinned.
 */
struct send_scratch_layout {
	struct bpf_fib_lookup fib;
	union {
		struct down_path_key_v1 key;
		struct path_counter_key_v1 counter_key;
		struct rate_bucket_key_v1 bucket_key;
		struct down_group_key_v1 group_key;
	};
	__u64 plan_members;
	/*
	 * The key of a flowlet in reflector_flowlets, and a new flowlet record
	 * for it. A map key and a map value can be in map memory, so a flowlet
	 * takes no stack of a function that the server ingress program calls.
	 */
	struct reflector_flowlet_key_v1 flowlet_key;
	struct flowlet_v1 flowlet;
	/*
	 * The running values of mup_client_plan and mup_down_plan. They live
	 * here and not in registers, so the states of the verifier at each step
	 * of their loops are the same.
	 */
	__u32 plan_mask;
	__u32 plan_code;
	__u32 plan_count;
	__u32 plan_total;
	__u32 plan_weight_or;
	__u32 plan_weight_and;
	__u32 plan_limit_and;
	__u32 plan_walk;
	__u32 plan_first;
	__u32 plan_best;
	/*
	 * The inputs of mup_down_plan. The server ingress program leaves only
	 * 48 bytes of stack to a function that it calls, so the plan keeps its
	 * values here and reads them again after each helper call.
	 */
	__u64 plan_nonce;
	__u64 plan_now;
	__u32 plan_ip;
	__u32 plan_bytes;
	__u32 plan_token;
	__u32 plan_usable;
	__u32 plan_limit;
	__u32 plan_cost;
	__u32 plan_listen;
	__u32 plan_mode;
	__u32 plan_weighted;
	__u32 plan_flags;
	__u32 plan_preferred;
	__u8 plan_weights[8];
};

/*
 * MUP_PLAN reads a plan value from the scratch memory. The compiler loads the
 * value again after each helper call, because the call can change the memory.
 * A volatile read is not used here: the compiler then keeps the address of
 * each field on the stack, and the stack is what the plan must save.
 */
#define MUP_PLAN(scratch, field) ((scratch)->field)

/* bpf2go cannot describe the unions of bpf_fib_lookup, so the map holds words. */
struct send_scratch {
	__u64 words[(sizeof(struct send_scratch_layout) + 7) / 8];
};

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct send_scratch);
} send_scratch SEC(".maps");

#define MUP_DUPLICATE_WINDOW_NS 2000000000ULL
/* A down path records the time of a reply at most this often. */
#define MUP_DOWN_SEEN_STEP_NS 1000000000ULL
#define MUP_EVENT_WINDOW_NS 60000000000ULL
#define MUP_EVENT_LIMIT 10U

static __always_inline void emit_drop_event(struct __sk_buff *skb, __u32 reason)
{
	struct event_limit_v1 *limiter;
	struct event_v1 *event;
	__u64 now;
	int allowed = 0;

	if (reason != MUP_DROP_PEER_TOKEN_POOL &&
	    reason != MUP_DROP_TARGET_PORT_POOL &&
	    reason != MUP_DROP_MAP_INVARIANT)
		return;
	limiter = bpf_map_lookup_elem(&event_limits, &reason);
	if (!limiter)
		return;
	now = bpf_ktime_get_ns();
	bpf_spin_lock(&limiter->lock);
	if (now < limiter->window_started_ns ||
	    now - limiter->window_started_ns >= MUP_EVENT_WINDOW_NS) {
		limiter->window_started_ns = now;
		limiter->emitted = 0;
	}
	if (limiter->emitted < MUP_EVENT_LIMIT) {
		limiter->emitted++;
		allowed = 1;
	}
	bpf_spin_unlock(&limiter->lock);
	if (!allowed)
		return;

	event = bpf_ringbuf_reserve(&events, sizeof(*event), 0);
	if (!event)
		return;
	*event = (struct event_v1){};
	event->timestamp_ns = now;
	event->reason = reason;
	event->ifindex = skb->ifindex;
	bpf_ringbuf_submit(event, 0);
}

static __always_inline void count_reason(__u32 reason)
{
	__u64 *counter;

	if (reason <= MUP_DROP_NONE || reason >= MUP_DROP_REASON_COUNT)
		return;
	counter = bpf_map_lookup_elem(&stats, &reason);
	if (counter)
		*counter += 1;
}

static __always_inline int count_and_drop(struct __sk_buff *skb, __u32 reason)
{
	count_reason(reason);
	emit_drop_event(skb, reason);
	return TC_ACT_SHOT;
}

/*
 * mup_count_client_path adds one data packet of bytes bytes to the client path
 * counter at index. The verifier checks this global function once, so a count
 * point adds no branch to the program that calls it.
 */
__attribute__((noinline)) int mup_count_client_path(__u32 index, __u32 bytes)
{
	struct path_counter_v1 *counter;

	if (index >= MUP_PATH_COUNTERS)
		return 0;
	counter = bpf_map_lookup_elem(&client_path_counters, &index);
	if (!counter)
		return 0;
	counter->packets += 1;
	counter->bytes += bytes;
	return 0;
}

/*
 * mup_count_server_path adds one data packet of bytes bytes to the counter of
 * one path of a client on the server, if Go created that counter. The key goes
 * into send_scratch, so the count takes no stack for it. A caller in a send
 * has no more use for the down path key there. The verifier checks this
 * global function once, so a count point adds no branch to the large server
 * programs.
 */
__attribute__((noinline)) int mup_count_server_path(__u32 advertised_ip,
						    __u64 instance_nonce,
						    __u32 path_id,
						    __u32 direction,
						    __u32 bytes)
{
	struct send_scratch_layout *scratch;
	struct path_counter_v1 *counter;
	__u32 scratch_key = 0;

	scratch = bpf_map_lookup_elem(&send_scratch, &scratch_key);
	if (!scratch)
		return 0;
	scratch->counter_key.client.advertised_ip = advertised_ip;
	scratch->counter_key.client.padding = 0;
	scratch->counter_key.client.instance_nonce = instance_nonce;
	scratch->counter_key.path_id = path_id;
	scratch->counter_key.direction = direction;
	counter = bpf_map_lookup_elem(&server_path_counters,
				      &scratch->counter_key);
	if (!counter)
		return 0;
	counter->packets += 1;
	counter->bytes += bytes;
	return 0;
}

/* The IPv4 total length of a parsed packet. */
static __always_inline __u32 mup_packet_length(const struct mup_packet *packet)
{
	return mup_read_be16((const __u8 *)&packet->ipv4->total_length);
}

/*
 * The router of a routed listener finds the node of a handshake initiation
 * from its mac1: a keyed BLAKE2s-128 of the initiation bytes 0 to 115, with
 * the mac1 key of the WireGuard server of the node. The mac1 field is at
 * bytes 116 to 131 of the 148-byte initiation.
 */
#define MUP_WG_PAYLOAD_OFFSET \
	(sizeof(struct ethhdr) + sizeof(struct mup_iphdr) + sizeof(struct mup_udphdr))
#define MUP_WG_MAC1_OFFSET 116
#define MUP_WG_MAC1_LEN 16

/*
 * router_scratch holds the BLAKE2s work of the router, so it takes no stack:
 * the chaining value h, the working state v and the message block m of a
 * compression, the initiation bytes 0 to 115 as words with zero padding to
 * two blocks, and the mac1 field. node_mask holds the nodes of the listener,
 * and node the node of the first matching key, or -1. It holds no state, so
 * it is not pinned.
 */
struct router_scratch {
	__u32 h[8];
	__u32 v[16];
	__u32 m[16];
	__u32 words[32];
	__u32 mac[4];
	__u32 node_mask;
	__s32 node;
};

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct router_scratch);
} router_scratch SEC(".maps");

/* BLAKE2s reads its message and writes its output as little-endian words. */
#if __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__
#define MUP_LE32(x) __builtin_bswap32(x)
#else
#define MUP_LE32(x) (x)
#endif

#define MUP_BLAKE2S_IV0 0x6a09e667U
#define MUP_BLAKE2S_IV1 0xbb67ae85U
#define MUP_BLAKE2S_IV2 0x3c6ef372U
#define MUP_BLAKE2S_IV3 0xa54ff53aU
#define MUP_BLAKE2S_IV4 0x510e527fU
#define MUP_BLAKE2S_IV5 0x9b05688cU
#define MUP_BLAKE2S_IV6 0x1f83d9abU
#define MUP_BLAKE2S_IV7 0x5be0cd19U

#define MUP_ROTR32(x, n) (((x) >> (n)) | ((x) << (32 - (n))))

/* The G function of BLAKE2s on the state v with the message words x and y. */
#define MUP_G(a, b, c, d, x, y)                                \
	do {                                                   \
		v[a] = v[a] + v[b] + m[x];                     \
		v[d] = MUP_ROTR32(v[d] ^ v[a], 16);            \
		v[c] = v[c] + v[d];                            \
		v[b] = MUP_ROTR32(v[b] ^ v[c], 12);            \
		v[a] = v[a] + v[b] + m[y];                     \
		v[d] = MUP_ROTR32(v[d] ^ v[a], 8);             \
		v[c] = v[c] + v[d];                            \
		v[b] = MUP_ROTR32(v[b] ^ v[c], 7);             \
	} while (0)

/* One round: the arguments are the message schedule (sigma) of the round. */
#define MUP_ROUND(s0, s1, s2, s3, s4, s5, s6, s7, s8, s9, s10, s11, s12, s13, \
		  s14, s15)                                                    \
	do {                                                                   \
		MUP_G(0, 4, 8, 12, s0, s1);                                    \
		MUP_G(1, 5, 9, 13, s2, s3);                                    \
		MUP_G(2, 6, 10, 14, s4, s5);                                   \
		MUP_G(3, 7, 11, 15, s6, s7);                                   \
		MUP_G(0, 5, 10, 15, s8, s9);                                   \
		MUP_G(1, 6, 11, 12, s10, s11);                                 \
		MUP_G(2, 7, 8, 13, s12, s13);                                  \
		MUP_G(3, 4, 9, 14, s14, s15);                                  \
	} while (0)

/*
 * mup_blake2s_compress runs the BLAKE2s compression of the block in s->m on
 * the chaining value s->h. counter is the number of bytes up to the end of the
 * block, and final marks the last block.
 */
static __always_inline void mup_blake2s_compress(struct router_scratch *s,
						 __u32 counter, __u32 final)
{
	/*
	 * Each step of a round reads and writes the state in the scratch map.
	 * Without volatile the compiler keeps the 16 words in registers and
	 * spills them to the stack, which the client program cannot spare.
	 */
	volatile __u32 *v = s->v;
	const volatile __u32 *m = s->m;

#pragma clang loop unroll(full)
	for (int index = 0; index < 8; index++)
		v[index] = s->h[index];
	v[8] = MUP_BLAKE2S_IV0;
	v[9] = MUP_BLAKE2S_IV1;
	v[10] = MUP_BLAKE2S_IV2;
	v[11] = MUP_BLAKE2S_IV3;
	v[12] = MUP_BLAKE2S_IV4 ^ counter;
	v[13] = MUP_BLAKE2S_IV5;
	v[14] = final ? ~MUP_BLAKE2S_IV6 : MUP_BLAKE2S_IV6;
	v[15] = MUP_BLAKE2S_IV7;
	MUP_ROUND(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15);
	MUP_ROUND(14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3);
	MUP_ROUND(11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4);
	MUP_ROUND(7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8);
	MUP_ROUND(9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13);
	MUP_ROUND(2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9);
	MUP_ROUND(12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11);
	MUP_ROUND(13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10);
	MUP_ROUND(6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5);
	MUP_ROUND(10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0);
#pragma clang loop unroll(full)
	for (int index = 0; index < 8; index++)
		s->h[index] ^= v[index] ^ v[index + 8];
}

/*
 * mup_router_try_key is the bpf_loop callback of mup_router_match. It checks
 * the router key slot "slot" against the initiation in router_scratch. A slot
 * matches when it is valid, its node is in node_mask, and its key gives the
 * mac1 of the initiation. The key holds the chaining value after the key
 * block, so a slot takes two compressions: bytes 0 to 63 up to byte 128 of
 * the keyed hash, then bytes 64 to 115 with zero padding up to byte 180, the
 * last block. The first 16 bytes of the output are the mac1. On a match it
 * writes the node and the slot plus one in bits 8 to 15 to router_scratch,
 * and returns 1, which ends the loop.
 */
static long mup_router_try_key(__u32 slot, void *unused)
{
	struct router_scratch *s;
	struct router_key_v1 *key;
	__u32 scratch_key = 0;
	__u32 index = slot;
	__u32 node;

	s = bpf_map_lookup_elem(&router_scratch, &scratch_key);
	if (!s)
		return 1;
	key = bpf_map_lookup_elem(&router_keys, &index);
	if (!key || !key->valid)
		return 0;
	node = key->node;
	if (node >= MUP_MAX_NODES || !((s->node_mask >> node) & 1))
		return 0;
#pragma clang loop unroll(full)
	for (int word = 0; word < 8; word++)
		s->h[word] = key->h[word];
#pragma clang loop unroll(disable)
	for (__u32 block = 0; block < 2; block++) {
		const __u32 *words = s->words + (block & 1) * 16;

#pragma clang loop unroll(full)
		for (int word = 0; word < 16; word++)
			s->m[word] = MUP_LE32(words[word]);
		mup_blake2s_compress(s, block ? 180 : 128, block);
	}
	if (s->h[0] != MUP_LE32(s->mac[0]) || s->h[1] != MUP_LE32(s->mac[1]) ||
	    s->h[2] != MUP_LE32(s->mac[2]) || s->h[3] != MUP_LE32(s->mac[3]))
		return 0;
	s->node = (__s32)(node | ((slot + 1) << 8));
	return 1;
}

/*
 * mup_router_match returns the node of the first router key slot that gives
 * the mac1 of the handshake initiation in the UDP packet skb and whose node
 * is in node_mask, with the slot plus one in bits 8 to 15, or -1. It walks the slots with bpf_loop, so the verifier
 * checks the BLAKE2s work of a slot once and not once for each slot. All
 * running values live in router_scratch, and the verifier checks this global
 * function once.
 */
__attribute__((noinline)) int mup_router_match(struct __sk_buff *skb,
					       __u32 node_mask)
{
	struct router_scratch *s;
	__u32 scratch_key = 0;

	s = bpf_map_lookup_elem(&router_scratch, &scratch_key);
	if (!s)
		return -1;
	if (bpf_skb_load_bytes(skb, MUP_WG_PAYLOAD_OFFSET, s->words,
			       MUP_WG_MAC1_OFFSET) ||
	    bpf_skb_load_bytes(skb, MUP_WG_PAYLOAD_OFFSET + MUP_WG_MAC1_OFFSET,
			       s->mac, MUP_WG_MAC1_LEN))
		return -1;
	s->words[29] = 0;
	s->words[30] = 0;
	s->words[31] = 0;
	s->node_mask = node_mask;
	s->node = -1;
	if (bpf_loop(MUP_MAX_ROUTER_KEYS, mup_router_try_key, (void *)0, 0) < 0)
		return -1;
	return s->node;
}

/*
 * mup_find_listener returns the listener of a local address and port: the
 * entry of that address, or else the entry of any address.
 */
static __always_inline struct client_listener_v1 *
mup_find_listener(__be32 local_ip, __u16 port)
{
	struct client_listener_key_v1 key = {};
	struct client_listener_v1 *listener;

	key.local_ip = local_ip;
	key.port = port;
	listener = bpf_map_lookup_elem(&client_listeners, &key);
	if (listener)
		return listener;
	key.local_ip = 0;
	return bpf_map_lookup_elem(&client_listeners, &key);
}

/* The node ID of a mask with one bit, as Go writes for a listener without routing. */
static __always_inline __u32 mup_single_node(__u32 mask)
{
	return ((mask & 0xaa) != 0) | (((mask & 0xcc) != 0) << 1) |
	       (((mask & 0xf0) != 0) << 2);
}

/*
 * A WireGuard index as the program keeps it: the four bytes in packet
 * order. The router writes and reads it the same way, so Go never decodes it.
 */
static __always_inline __u32 mup_wg_index(const __u8 *bytes)
{
	return (__u32)bytes[0] | ((__u32)bytes[1] << 8) |
	       ((__u32)bytes[2] << 16) | ((__u32)bytes[3] << 24);
}

/*
 * mup_route_peer returns the node of a peer packet on a routed listener with
 * the nodes in node_mask, or a negative drop reason. A handshake initiation
 * goes to the node whose router key matches its mac1, and key gets the slot
 * of that key plus one. Other packets leave key as it is. Another packet goes to
 * the node of its endpoint record. A transport packet or a cookie reply from
 * an unknown endpoint goes to the node of its receiver index.
 */
static __always_inline int mup_route_peer(struct __sk_buff *skb,
					  const struct mup_packet *packet,
					  const struct peer_endpoint_key_v1 *endpoint,
					  __u32 node_mask, __u32 *key)
{
	struct peer_token_value_v1 *existing;
	__u32 *indexed;
	__u32 index;
	__u8 type;
	int node;

	if (!mup_payload_fits(packet, 8))
		return -MUP_DROP_WG_LENGTH;
	type = packet->payload[0];
	if (type == 1) {
		node = mup_router_match(skb, node_mask);
		if (node < 0)
			return -MUP_DROP_ROUTER_NO_MATCH;
		*key = ((__u32)node >> 8) & 0xff;
		return node & 7;
	}
	existing = bpf_map_lookup_elem(&client_peer_by_endpoint, endpoint);
	if (existing && ((node_mask >> (existing->node & 7)) & 1))
		return existing->node & 7;
	if (type != 3 && type != 4)
		return -MUP_DROP_ROUTER_UNKNOWN;
	index = mup_wg_index(packet->payload + 4);
	indexed = bpf_map_lookup_elem(&router_index_node, &index);
	if (!indexed || !((node_mask >> (*indexed & 7)) & 1))
		return -MUP_DROP_ROUTER_UNKNOWN;
	return *indexed & 7;
}

/*
 * mup_router_learn records the sender index of a handshake response that a
 * node sends to a peer on a routed listener, so the transport packets of the
 * peer find the node by their receiver index after the peer moves.
 */
static __always_inline void mup_router_learn(const struct mup_packet *packet,
					     const struct peer_endpoint_value_v1 *reverse)
{
	struct client_listener_v1 *listener;
	__u32 index;
	__u32 node;

	if (!mup_payload_fits(packet, 8) || packet->payload[0] != 2)
		return;
	listener = mup_find_listener(reverse->endpoint.local_ip,
				     reverse->endpoint.listen_port);
	if (!listener || !listener->routed)
		return;
	index = mup_wg_index(packet->payload + 4);
	node = reverse->node & 7;
	bpf_map_update_elem(&router_index_node, &index, &node, BPF_ANY);
}

/*
 * mup_set_endpoint_node moves an endpoint record to node, in both of its
 * entries, when the router found another node for the peer.
 */
static __always_inline void mup_set_endpoint_node(
	struct peer_token_value_v1 *existing, __u32 node)
{
	struct peer_endpoint_value_v1 *reverse;
	__u32 token = existing->peer_token;

	if (existing->node == node)
		return;
	existing->node = node;
	reverse = bpf_map_lookup_elem(&client_endpoint_by_token, &token);
	if (reverse)
		reverse->node = node;
}

/*
 * get_or_create_client_route returns the token of the endpoint, and makes a
 * new route for a new endpoint. key is the router key slot plus one of a
 * handshake initiation, or 0 to keep the key of the route.
 */
static __always_inline int get_or_create_client_route(
	const struct peer_endpoint_key_v1 *endpoint,
	__u32 ifindex,
	__u32 node,
	__u32 key,
	__u32 *peer_token)
{
	struct peer_token_value_v1 *existing;
	struct peer_token_value_v1 candidate = {};
	struct peer_endpoint_value_v1 reverse = {};
	__u64 now = bpf_ktime_get_ns();
	__u32 allocated = 0;
	__u32 first_route = 1;
	__u32 *source_routes;
	long update_error;

	existing = bpf_map_lookup_elem(&client_peer_by_endpoint, endpoint);
	if (existing) {
		existing->last_seen_ns = now;
		*peer_token = existing->peer_token;
		mup_set_endpoint_node(existing, node);
		if (key)
			existing->key = key;
		return MUP_DROP_NONE;
	}

	source_routes = bpf_map_lookup_elem(&client_routes_by_source,
					    &endpoint->source_ip);
	if (source_routes && *source_routes >= MUP_MAX_ROUTES_PER_SOURCE)
		return MUP_DROP_SOURCE_LIMIT;

	if (bpf_map_pop_elem(&free_peer_tokens, &allocated))
		return MUP_DROP_PEER_TOKEN_POOL;
	if (allocated == 0 || allocated > MUP_MAX_PEER_TOKEN) {
		bpf_map_push_elem(&free_peer_tokens, &allocated, BPF_ANY);
		return MUP_DROP_MAP_INVARIANT;
	}

	candidate.peer_token = allocated;
	candidate.node = node;
	candidate.key = key;
	candidate.last_seen_ns = now;
	update_error = bpf_map_update_elem(&client_peer_by_endpoint, endpoint,
					   &candidate, BPF_NOEXIST);
	if (update_error) {
		bpf_map_push_elem(&free_peer_tokens, &allocated, BPF_ANY);
		existing = bpf_map_lookup_elem(&client_peer_by_endpoint, endpoint);
		if (!existing)
			return MUP_DROP_MAP_INVARIANT;
		existing->last_seen_ns = now;
		*peer_token = existing->peer_token;
		mup_set_endpoint_node(existing, node);
		if (key)
			existing->key = key;
		return MUP_DROP_NONE;
	}

	reverse.endpoint = *endpoint;
	reverse.ifindex = ifindex;
	reverse.node = node;
	reverse.last_seen_ns = now;
	update_error = bpf_map_update_elem(&client_endpoint_by_token, &allocated,
					   &reverse, BPF_NOEXIST);
	if (update_error) {
		bpf_map_delete_elem(&client_peer_by_endpoint, endpoint);
		bpf_map_push_elem(&free_peer_tokens, &allocated, BPF_ANY);
		return MUP_DROP_MAP_INVARIANT;
	}

	if (source_routes) {
		__sync_fetch_and_add(source_routes, 1);
	} else if (bpf_map_update_elem(&client_routes_by_source,
				       &endpoint->source_ip, &first_route,
				       BPF_NOEXIST)) {
		source_routes = bpf_map_lookup_elem(&client_routes_by_source,
						    &endpoint->source_ip);
		if (source_routes)
			__sync_fetch_and_add(source_routes, 1);
	}

	*peer_token = allocated;
	return MUP_DROP_NONE;
}

static __always_inline __u32 mup_mask_has(__u32 mask, __u32 index)
{
	__u32 bit = (mask >> index) & 1;

	asm volatile("" : "+r"(bit));
	return bit;
}

static __always_inline __u32 mup_mask64_has(__u64 mask, __u32 index)
{
	__u64 bit = (mask >> (index & 63)) & 1;

	asm volatile("" : "+r"(bit));
	return bit;
}

/* A source range is set when first is not 0 and last is not below first. */
static __always_inline int mup_src_has(__u16 first, __u16 last)
{
	return first && last >= first;
}

static __always_inline int mup_src_contains(__u16 first, __u16 last,
					    __u16 value)
{
	return mup_src_has(first, last) && value >= first && value <= last;
}

/*
 * mup_src_random returns a random value from first to last of a set range.
 * mup_src_pick does the same, or returns fallback when the range is not set.
 * A caller picks once for each copy that it sends and gives the value to the
 * rewrite, so the checksum math of that copy sees one value.
 */
static __always_inline __u16 mup_src_random(__u16 first, __u16 last)
{
	return first + bpf_get_prandom_u32() % ((__u32)last - first + 1);
}

static __always_inline __u16 mup_src_pick(__u16 first, __u16 last,
					  __u16 fallback)
{
	if (!mup_src_has(first, last))
		return fallback;
	return mup_src_random(first, last);
}

/*
 * mup_icmp_tag returns the path tag in the Echo sequence of an ICMP packet,
 * or 0 for a UDP packet. A tag above MUP_MAX_PATH_TAG is not a path tag, for
 * example the 0xffff that a device writes when it completes a partial
 * checksum, so it counts as 0.
 */
static __always_inline __u32 mup_icmp_tag(const struct mup_packet *packet)
{
	const struct mup_icmphdr *icmp = packet->l4;
	__u32 tag;

	if (packet->transport != MUP_TRANSPORT_ICMP)
		return 0;
	tag = MUP_ICMP_SEQUENCE_TAG(mup_read_be16((const __u8 *)&icmp->sequence));
	return tag > MUP_MAX_PATH_TAG ? 0 : tag;
}

/*
 * mup_src_match checks the source port of a reply, or its ICMP identifier,
 * against one path of the client. src is the source range of the path, and
 * slot is its slot. A UDP reply of a path with a range comes from a port of
 * the range. A tagged ICMP reply has the tag of the slot and an identifier of
 * the range of the path. An untagged reply has the server port of the path.
 * A path with a range takes an untagged ICMP reply too, because a partial
 * reply of the server cannot carry the tag.
 */
static __always_inline int mup_src_match(const struct path_src_v1 *src,
					 __u16 server_port, __u16 observed,
					 __u8 transport, __u32 tag, __u32 slot)
{
	__u16 first = src ? src->first : 0;
	__u16 last = src ? src->last : 0;

	if (transport == MUP_TRANSPORT_ICMP && tag)
		return tag == slot + 1 && mup_src_contains(first, last, observed);
	if (transport == MUP_TRANSPORT_UDP && mup_src_has(first, last))
		return observed >= first && observed <= last;
	return observed == server_port;
}

/*
 * mup_peer_hash is the hash of a peer token that the per-peer balance mode of a
 * pool uses: the member of a peer is the hash modulo the member count.
 */
static __always_inline __u32 mup_peer_hash(__u32 peer_token)
{
	__u32 hash = peer_token * 0x9e3779b1U;

	return hash ^ (hash >> 16);
}

/*
 * mup_flowlet_step moves the flowlet record of a peer at now and returns its
 * offset. A pause longer than MUP_FLOWLET_GAP_NS since the last packet moves
 * the peer to the next member. The difference of the times is signed, so a
 * later time that another CPU wrote does not count as a pause.
 */
static __always_inline __u32 mup_flowlet_step(struct flowlet_v1 *flowlet,
					      __u64 now)
{
	if ((__s64)(now - flowlet->last_ns) > (__s64)MUP_FLOWLET_GAP_NS)
		flowlet->offset += 1;
	flowlet->last_ns = now;
	return flowlet->offset;
}

/*
 * mup_up_flowlet returns the start of peer peer_token on the ingress reflect
 * pool of client path slot index in the per-packet balance mode: the per-peer
 * hash plus the flowlet offset of the peer. The start modulo the member count
 * is the member. It records the packet in up_reflect_flowlets, and the first
 * packet of a peer creates its record with the offset 0. The room check of a
 * bandwidth limit per member and the member choice of one packet both call it
 * with the same key, so the second call sees no pause and returns the same
 * start. The verifier checks this global function once.
 */
__attribute__((noinline)) __u32 mup_up_flowlet(__u32 index, __u32 peer_token)
{
	struct up_flowlet_key_v1 key = {};
	struct flowlet_v1 *flowlet;
	__u64 now = bpf_ktime_get_ns();

	key.slot = index & 7;
	key.peer_token = peer_token;
	flowlet = bpf_map_lookup_elem(&up_reflect_flowlets, &key);
	if (!flowlet) {
		struct flowlet_v1 fresh = { .last_ns = now };

		bpf_map_update_elem(&up_reflect_flowlets, &key, &fresh,
				    BPF_NOEXIST);
		return mup_peer_hash(peer_token);
	}
	return mup_peer_hash(peer_token) + mup_flowlet_step(flowlet, now);
}

/*
 * apply_up_reflect reflects the upstream of an up path through a member of its
 * pool, when the slot has an up_reflect_members entry. It picks a member by the
 * balance mode, and it rewrites a local copy of the path. On an ICMP path the
 * source becomes the server and the destination becomes the member, so the
 * member answers the server with an Echo Reply. On a UDP path the source
 * becomes the member and the destination stays the server. A slot without an
 * entry, or with no member, keeps the path as it is. A member_code that is not
 * 0 is the member index plus one that the bandwidth limit chose, and it takes
 * the place of the balance mode.
 */
static __always_inline void apply_up_reflect(__u32 index,
					     struct path_config_v1 *path,
					     __u32 peer_token, __u32 member_code)
{
	struct up_reflect_v1 *reflect;
	__be32 member = 0;
	__be32 server;
	__u32 count;
	__u32 slot;

	reflect = bpf_map_lookup_elem(&up_reflect_members, &index);
	if (!reflect)
		return;
	count = reflect->count;
	if (count == 0 || count > MUP_MAX_POOL)
		return;
	if (member_code) {
		slot = member_code - 1;
	} else {
		/*
		 * The per-peer mode hashes the peer token to a member. The
		 * per-packet mode adds the flowlet offset of the peer, so the
		 * peer stays on a member until it pauses.
		 */
		if (reflect->flags & MUP_FLAG_BALANCE_PER_PACKET)
			slot = mup_up_flowlet(index, peer_token) % count;
		else
			slot = mup_peer_hash(peer_token) % count;
	}
#pragma clang loop unroll(full)
	for (int member_index = 0; member_index < MUP_MAX_POOL; member_index++) {
		if ((__u32)member_index == slot)
			member = reflect->members[member_index];
	}
	if (!member)
		return;
	server = path->destination_ip;
	if (path->transport == MUP_TRANSPORT_ICMP) {
		path->source_ip = server;
		path->destination_ip = member;
	} else {
		path->source_ip = member;
	}
}

/*
 * mup_bucket_take decides whether bucket has room for a packet of bytes bytes
 * at now, and takes the bytes when it has. It is the virtual scheduling form of
 * GCRA: the packet moves the theoretical arrival time by its cost, and it has
 * room when that time stays at most burst_ns ahead of now. A compare-and-swap
 * writes the new time, so all CPUs share one bucket without a lock. A packet
 * that loses the race to another CPU has room without a write. A second
 * attempt would multiply the states of the verifier at each call, and the
 * limit stays close without it.
 *
 * The later of tat and now comes without a branch: ahead is all ones when tat
 * is after now. The times are far below 2^63, so the sign of their difference
 * tells. The barrier keeps the compiler from turning it into a branch.
 */
static __always_inline int mup_bucket_take(struct rate_bucket_v1 *bucket,
					   __u32 bytes, __u64 now)
{
	__u64 charge = bucket->cost_q16;
	__u64 tat;
	__u64 ahead;
	__u64 next;

	if (!charge)
		return 1;
	/*
	 * The charge comes first and the burst is read last, so few values
	 * are in use at one time. The plan of the server has almost no stack
	 * for the values that do not fit the registers.
	 */
	charge = ((__u64)bytes * charge) >> 16;
	tat = *(volatile __u64 *)&bucket->tat_ns;
	ahead = (__u64)((__s64)(now - tat) >> 63);
	asm volatile("" : "+r"(ahead));
	next = now + ((tat - now) & ahead) + charge;
	if (next - now > bucket->burst_ns)
		return 0;
	__sync_val_compare_and_swap(&bucket->tat_ns, tat, next);
	return 1;
}

/* The bucket of client_rate_buckets at index, or room when it is missing. */
static __always_inline int client_bucket_take(__u32 index, __u32 bytes,
					      __u64 now)
{
	struct rate_bucket_v1 *bucket;

	bucket = bpf_map_lookup_elem(&client_rate_buckets, &index);
	return !bucket || mup_bucket_take(bucket, bytes, now);
}

/*
 * client_path_room decides whether client path slot index has room for a data
 * packet of bytes bytes, and takes the bytes from the bucket that has room. A
 * path that wraps the packet for a bridge counts MUP_BRIDGE_OVERHEAD more. It
 * returns -1 without room, 0 for a path without a limit or with one bucket,
 * and the member index plus one for a limit per member. The member choice
 * starts at the member that apply_up_reflect picks, and goes on in the order
 * of the member list while a member has no room.
 */
static __always_inline int client_path_room(__u32 index, __u32 bytes,
					    __u32 peer_token, __u64 now)
{
	struct path_config_v1 *path;
	struct up_reflect_v1 *reflect;
	__u32 key = index & 7;
	__u32 base = MUP_RATE_MEMBER_BASE + key * MUP_MAX_POOL;
	__u32 count;
	__u32 start;
	__u8 limit;

	path = bpf_map_lookup_elem(&path_config, &key);
	if (!path)
		return 0;
	limit = path->limit;
	if (!(limit & (MUP_LIMIT_PATH | MUP_LIMIT_MEMBER)))
		return 0;
	if (path->bridge)
		bytes += MUP_BRIDGE_OVERHEAD;
	if (limit & MUP_LIMIT_PATH)
		return client_bucket_take(key, bytes, now) ? 0 : -1;
	reflect = bpf_map_lookup_elem(&up_reflect_members, &key);
	count = reflect ? reflect->count & 31 : 0;
	if (count == 0 || count > MUP_MAX_POOL)
		return client_bucket_take(base, bytes, now) ? 0 : -1;
	/* The start of apply_up_reflect, with the same flowlet key. */
	if (reflect->flags & MUP_FLAG_BALANCE_PER_PACKET)
		start = mup_up_flowlet(key, peer_token) % count;
	else
		start = mup_peer_hash(peer_token) % count;
	/*
	 * The loop is unrolled, so each step is a constant that the verifier
	 * compares with count, and the walk ends after MUP_MAX_POOL steps.
	 */
#pragma clang loop unroll(full)
	for (int step = 0; step < MUP_MAX_POOL; step++) {
		__u32 member = start + step;

		/*
		 * A step past the list is skipped, not a break. A break on
		 * count gives the loop a length that the compiler does not
		 * know, and it then refuses to unroll the loop.
		 */
		if ((__u32)step >= count)
			continue;
		if (member >= count)
			member -= count;
		member &= MUP_MAX_POOL - 1;
		if (client_bucket_take(base + member, bytes, now))
			return member + 1;
	}
	return -1;
}

/*
 * mup_client_plan picks the paths of a data packet of bytes bytes in a group
 * whose paths have a bandwidth limit. usable_mask holds the usable path slots.
 * The failover mode takes the paths in the order of their priority, and uses
 * the first one with room. The balancer mode takes the path of the hash first,
 * and then the others in the failover order. When every usable path has a
 * limit and their weights differ, the hash shares the peers by the weights,
 * and otherwise it is the hash of select_client_path. The burst mode takes
 * every usable path with room.
 *
 * It returns the slot of the path in bits 0 to 2 and its member code in bits
 * 8 to 12, or in the burst mode the mask of the slots, and their member codes
 * in plan_members of send_scratch. A packet that no path has room for gets
 * -MUP_DROP_RATE_LIMIT, and a group without a valid path -MUP_DROP_NO_PATH.
 * The running values live in send_scratch, so the verifier walks each step of
 * the loops once. The verifier checks this global function once.
 */
__attribute__((noinline)) int mup_client_plan(__u32 usable_mask, __u32 mode,
					      __u32 peer_token, __u32 bytes)
{
	struct send_scratch_layout *scratch;
	struct path_config_v1 *path;
	__u32 scratch_key = 0;
	__u64 now = bpf_ktime_get_ns();
	__u32 first = 8;
	__u32 target;
	__u32 hash;
	int code;

	scratch = bpf_map_lookup_elem(&send_scratch, &scratch_key);
	if (!scratch)
		return -MUP_DROP_MAP_INVARIANT;
	scratch->plan_members = 0;
	scratch->plan_mask = 0;
	scratch->plan_count = 0;
	scratch->plan_total = 0;
	scratch->plan_weight_or = 0;
	scratch->plan_weight_and = 0xff;
	scratch->plan_limit_and = 1;
#pragma clang loop unroll(full)
	for (int index = 0; index < 8; index++) {
		__u32 key = index;
		__u32 weight;

		if (!mup_mask_has(usable_mask, index))
			continue;
		path = bpf_map_lookup_elem(&path_config, &key);
		if (!path || !path->destination_ip || !path->ifindex ||
		    path->transport > MUP_TRANSPORT_ICMP)
			continue;
		weight = path->weight;
		scratch->plan_mask |= 1U << index;
		scratch->plan_count += 1;
		scratch->plan_total += weight;
		scratch->plan_weight_or |= weight;
		scratch->plan_weight_and &= weight;
		if (!path->limit)
			scratch->plan_limit_and = 0;
	}
	if (!scratch->plan_mask)
		return -MUP_DROP_NO_PATH;

	if (mode == MUP_MODE_BURST) {
		scratch->plan_code = 0;
#pragma clang loop unroll(full)
		for (int index = 0; index < 8; index++) {
			if (!((scratch->plan_mask >> index) & 1))
				continue;
			code = client_path_room(index, bytes, peer_token, now);
			if (code < 0)
				continue;
			scratch->plan_code |= 1U << index;
			scratch->plan_members |= (__u64)(code & 0x1f) << (index * 8);
		}
		if (!scratch->plan_code)
			return -MUP_DROP_RATE_LIMIT;
		return scratch->plan_code & 0xff;
	}

	if (mode == MUP_MODE_BALANCER) {
		/*
		 * Equal weights give the hash of select_client_path, so a group
		 * keeps the placement of its peers.
		 */
		__u32 weighted = scratch->plan_limit_and && scratch->plan_total &&
				 scratch->plan_weight_or != scratch->plan_weight_and;

		hash = peer_token * 0x9e3779b1U ^ usable_mask * 0x85ebca6bU;
		hash ^= hash >> 16;
		target = weighted ? hash % scratch->plan_total :
				    hash % scratch->plan_count;
		scratch->plan_walk = 0;
		scratch->plan_first = 8;
#pragma clang loop unroll(full)
		for (int index = 0; index < 8; index++) {
			__u32 key = index;

			if (!((scratch->plan_mask >> index) & 1))
				continue;
			path = bpf_map_lookup_elem(&path_config, &key);
			if (!path)
				continue;
			scratch->plan_walk += weighted ? path->weight : 1;
			if (scratch->plan_first == 8 && target < scratch->plan_walk)
				scratch->plan_first = index;
		}
		first = scratch->plan_first & 0xf;
		if (first < 8) {
			code = client_path_room(first, bytes, peer_token, now);
			if (code >= 0)
				return first | ((code & 0x1f) << 8);
		}
	}

	/*
	 * The failover order: each round takes the untried path with the
	 * lowest priority, and the lowest slot among equal priorities, as
	 * select_client_path does.
	 */
	scratch->plan_code = 0;
#pragma clang loop unroll(full)
	for (int round = 0; round < 8; round++) {
		__u32 best;
		__u32 slot;

		scratch->plan_best = 0xffff;
#pragma clang loop unroll(full)
		for (int index = 0; index < 8; index++) {
			__u32 key = index;
			__u32 order;

			if (!((scratch->plan_mask >> index) & 1) ||
			    ((scratch->plan_code >> index) & 1))
				continue;
			path = bpf_map_lookup_elem(&path_config, &key);
			if (!path)
				continue;
			order = ((__u32)path->priority << 3) | index;
			if (order < scratch->plan_best)
				scratch->plan_best = order;
		}
		best = scratch->plan_best;
		if (best > 0x7ff)
			break;
		slot = best & 7;
		scratch->plan_code |= 1U << slot;
		if (slot == first)
			continue;
		code = client_path_room(slot, bytes, peer_token, now);
		if (code >= 0)
			return slot | ((code & 0x1f) << 8);
	}
	return -MUP_DROP_RATE_LIMIT;
}

/*
 * client_plan_path runs mup_client_plan for a single path mode and returns
 * its path, with the member code in member_out, or 0 with the drop reason in
 * reason_out.
 */
static __always_inline struct path_config_v1 *client_plan_path(
	const struct path_group_v1 *group, __u32 usable_mask, __u32 peer_token,
	__u32 bytes, __u32 *selected_index_out, __u32 *member_out,
	__u32 *reason_out)
{
	int plan = mup_client_plan(usable_mask, group->mode, peer_token, bytes);
	__u32 selected_index;

	if (plan < 0) {
		*reason_out = (__u32)-plan;
		return 0;
	}
	selected_index = plan & 7;
	*selected_index_out = selected_index;
	*member_out = (plan >> 8) & 0x1f;
	return bpf_map_lookup_elem(&path_config, &selected_index);
}

/*
 * select_client_path picks the path of a data packet of bytes bytes in a
 * failover or balancer group. When the path that it picks has a bandwidth
 * limit, mup_client_plan decides instead, so a group without a limit tests
 * one field more than before. Go sets the weights of a group only when each
 * of its paths has a limit, so the hash path then has one too. The member
 * code goes to member_out, and the drop reason of no path to reason_out.
 */
static __always_inline struct path_config_v1 *select_client_path(
	const struct path_group_v1 *group, __u32 peer_token, __u32 bytes,
	__u32 *selected_index_out, __u32 *member_out, __u32 *reason_out)
{
	struct path_state_v1 *state;
	struct path_config_v1 *path;
	struct path_config_v1 *selected = 0;
	__u32 state_key = 0;
	__u32 selected_index = 0;
	__u32 healthy_count = 0;
	__u32 usable_mask;
	__u8 selected_priority = 0xff;

	*selected_index_out = 0;
	*member_out = 0;
	*reason_out = MUP_DROP_NO_PATH;
	state = bpf_map_lookup_elem(&path_state, &state_key);
	if (!state)
		return 0;
	usable_mask = state->healthy_mask & group->path_mask;
	if (!usable_mask)
		return 0;

	if (group->mode == MUP_MODE_BALANCER) {
#pragma clang loop unroll(full)
		for (int index = 0; index < 8; index++) {
			if (!mup_mask_has(usable_mask, index))
				continue;
			__u32 key = index;
			path = bpf_map_lookup_elem(&path_config, &key);
			if (path && path->destination_ip && path->ifindex)
				healthy_count++;
		}
		if (!healthy_count)
			return 0;
		__u32 hash = peer_token * 0x9e3779b1U ^ usable_mask * 0x85ebca6bU;
		hash ^= hash >> 16;
		__u32 ordinal = hash % healthy_count;
		healthy_count = 0;
#pragma clang loop unroll(full)
		for (int index = 0; index < 8; index++) {
			if (!mup_mask_has(usable_mask, index))
				continue;
			__u32 key = index;
			path = bpf_map_lookup_elem(&path_config, &key);
			if (!path || !path->destination_ip || !path->ifindex)
				continue;
			if (healthy_count == ordinal) {
				selected = path;
				selected_index = index;
				break;
			}
			healthy_count++;
		}
	} else {
#pragma clang loop unroll(full)
		for (int index = 0; index < 8; index++) {
			if (!mup_mask_has(usable_mask, index))
				continue;
			__u32 key = index;
			path = bpf_map_lookup_elem(&path_config, &key);
			if (!path || !path->destination_ip || !path->ifindex)
				continue;
			if (!selected || path->priority < selected_priority) {
				selected = path;
				selected_priority = path->priority;
				selected_index = index;
			}
		}
	}
	if (!selected)
		return 0;
	if (selected->limit)
		return client_plan_path(group, usable_mask, peer_token, bytes,
					selected_index_out, member_out,
					reason_out);
	*selected_index_out = selected_index;
	return bpf_map_lookup_elem(&path_config, &selected_index);
}

/* A prefix mask in network byte order. The BPF target is little-endian. */
static __always_inline __be32 mup_prefix_netmask(__u8 prefix)
{
	if (prefix == 0)
		return 0;
	if (prefix >= 32)
		return 0xffffffff;
	return __builtin_bswap32(0xffffffffU << (32 - prefix));
}

/*
 * A downstream packet must come from a path of the group of its peer: from
 * the server of the path, from the return IP of the path if it has one, or
 * from any address in the return pool of the path if it has a pool. Its port
 * must match the path as mup_src_match says, and tag is its path tag.
 */
static __always_inline int is_client_downstream_source(
	const struct mup_packet *packet, __u32 path_mask, __u32 tag)
{
	struct path_config_v1 *path;
	struct path_return_v1 *path_return;
	struct path_src_v1 *src;
	__be32 source = packet->ipv4->source;
	__be32 expected_ip;
	int matched;
	__u16 observed_port = packet->transport == MUP_TRANSPORT_UDP ?
				  packet->source_port : packet->server_port;

#pragma clang loop unroll(full)
	for (int index = 0; index < 8; index++) {
		if (!mup_mask_has(path_mask, index))
			continue;
		__u32 key = index;
		path = bpf_map_lookup_elem(&path_config, &key);
		path_return = bpf_map_lookup_elem(&path_returns, &key);
		if (!path || !path_return)
			continue;
		if (path_return->flags & MUP_FLAG_RETURN_POOL) {
			__be32 mask = mup_prefix_netmask(path_return->prefix);
			matched = (source & mask) ==
				  (path_return->return_ip & mask);
		} else {
			expected_ip = (path_return->flags & MUP_FLAG_RETURN_IP) ?
					      path_return->return_ip :
					      path->destination_ip;
			matched = expected_ip == source;
		}
		if (!matched || path->transport != packet->transport)
			continue;
		src = bpf_map_lookup_elem(&client_path_src, &key);
		if (mup_src_match(src, path->server_port, observed_port,
				  packet->transport, tag, index))
			return 1;
	}
	return 0;
}

/*
 * A group with separate down paths also accepts a reply from one of its down
 * paths: from the server address of a direct path, from the return IP of the
 * path, or from any address in its return pool. Its port must match the down
 * path as mup_src_match says, and tag is its path tag. The match records the
 * time, at most once a second, so mupctl can show which down paths carry data.
 * It also counts the packet on the egress path counter of the slot. The
 * caller passes no control frame here.
 */
static __always_inline int is_client_down_source(
	const struct mup_packet *packet, __u32 down_mask, __u32 tag)
{
	struct client_down_path_v1 *down;
	struct path_src_v1 *src;
	__be32 source = packet->ipv4->source;
	int matched;
	__u16 observed_port = packet->transport == MUP_TRANSPORT_UDP ?
				  packet->source_port : packet->server_port;

#pragma clang loop unroll(full)
	for (int index = 0; index < 8; index++) {
		if (!mup_mask_has(down_mask, index))
			continue;
		__u32 key = index;
		down = bpf_map_lookup_elem(&client_down_paths, &key);
		if (!down || !down->server_ip)
			continue;
		if (down->flags & MUP_FLAG_RETURN_POOL) {
			__be32 mask = mup_prefix_netmask(down->prefix);
			matched = (source & mask) == (down->return_ip & mask);
		} else if (down->flags & MUP_FLAG_RETURN_IP) {
			matched = down->return_ip == source;
		} else {
			matched = down->server_ip == source;
		}
		if (!matched || down->transport != packet->transport)
			continue;
		src = bpf_map_lookup_elem(&client_down_src, &key);
		if (mup_src_match(src, down->server_port, observed_port,
				  packet->transport, tag, index)) {
			__u64 now = bpf_ktime_get_ns();

			if (now - down->last_seen_ns > MUP_DOWN_SEEN_STEP_NS)
				down->last_seen_ns = now;
			mup_count_client_path(MUP_PATH_COUNTER_EGRESS_BASE + index,
					      mup_packet_length(packet));
			return 1;
		}
	}
	return 0;
}

/*
 * is_client_icmp_port reports an Echo Reply of a client path. An untagged
 * reply has the server port of an ICMP path or down path as its identifier.
 * A reply with tag T belongs to slot T - 1 only, so its check needs no loop:
 * the path or the down path of the slot must use ICMP and have a source range
 * that holds the identifier.
 */
static __always_inline int is_client_icmp_port(
	const struct mup_packet *packet, __u32 tag)
{
	struct path_config_v1 *path;
	struct client_down_path_v1 *down;
	struct path_src_v1 *src;

	if (tag) {
		__u32 key = (tag - 1) & 7;

		path = bpf_map_lookup_elem(&path_config, &key);
		src = bpf_map_lookup_elem(&client_path_src, &key);
		if (path && src && path->destination_ip &&
		    path->transport == MUP_TRANSPORT_ICMP &&
		    mup_src_contains(src->first, src->last, packet->server_port))
			return 1;
		down = bpf_map_lookup_elem(&client_down_paths, &key);
		src = bpf_map_lookup_elem(&client_down_src, &key);
		return down && src && down->server_ip &&
		       down->transport == MUP_TRANSPORT_ICMP &&
		       mup_src_contains(src->first, src->last,
					packet->server_port);
	}
#pragma clang loop unroll(full)
	for (int index = 0; index < 8; index++) {
		__u32 key = index;
		path = bpf_map_lookup_elem(&path_config, &key);
		if (path && path->destination_ip &&
		    path->transport == MUP_TRANSPORT_ICMP &&
		    path->server_port == packet->server_port)
			return 1;
		down = bpf_map_lookup_elem(&client_down_paths, &key);
		if (down && down->server_ip &&
		    down->transport == MUP_TRANSPORT_ICMP &&
		    down->server_port == packet->server_port)
			return 1;
	}
	return 0;
}

/*
 * A server with a downstream burst sends each reply on several down paths.
 * The client keeps the first copy of each message for 2 seconds and drops the
 * others, so each peer gets one copy. The key is the token and the first 24
 * WireGuard bytes, which hold the counter of a data message.
 */
static __always_inline int check_client_duplicate(
	const struct mup_packet *packet, __u32 peer_token)
{
	struct client_duplicate_key_v1 duplicate = {};
	__u64 now = bpf_ktime_get_ns();
	__u64 *seen;

	if (!mup_payload_fits(packet, sizeof(duplicate.identity)))
		return MUP_DROP_WG_LENGTH;
	duplicate.peer_token = peer_token;
#pragma clang loop unroll(full)
	for (int index = 0; index < sizeof(duplicate.identity); index++)
		duplicate.identity[index] = packet->payload[index];
	seen = bpf_map_lookup_elem(&client_duplicate_cache, &duplicate);
	if (seen && now >= *seen && now - *seen < MUP_DUPLICATE_WINDOW_NS)
		return MUP_DROP_DUPLICATE;
	if (bpf_map_update_elem(&client_duplicate_cache, &duplicate, &now, BPF_ANY))
		return MUP_DROP_MAP_INVARIANT;
	return MUP_DROP_NONE;
}

static __always_inline int redirect_packet(__u32 ifindex)
{
	if (!ifindex)
		return TC_ACT_SHOT;
	return bpf_redirect_neigh(ifindex, 0, 0, 0);
}

/*
 * mup_bridge_wrap puts a packet in the wrapper of a MUP bridge. It inserts 20
 * bytes after the IPv4 header for a UDP header and a bridge header, and turns
 * the IPv4 header into a UDP packet from local_ip to bridge_ip. Bits 0 to 15
 * of ports are the destination port, which picks the entry of the bridge.
 * Bits 16 to 31 are the source port, and 0 there means the destination port
 * at both ends. A BPF function has at most five arguments, so both ports
 * share one. The bridge header keeps the protocol and the addresses of the
 * packet. The transport header and the payload do not move, so the inner
 * checksum stays valid, and a partial checksum stays partial. Not every
 * device completes a partial checksum behind the wrapper, so the bridge
 * completes one that arrives incomplete. The outer UDP checksum is zero. A
 * wrapper that a reflector answers to the bridge goes from the bridge address
 * to the reflector, so its caller passes those two addresses as local_ip and
 * bridge_ip, and then calls mup_bridge_echo. The function returns
 * MUP_DROP_BRIDGE_SIZE without a change if the wrapped packet does not fit
 * the MTU of ifindex, and another drop reason if it fails after the change.
 * The verifier checks this global function once for all callers.
 */
__attribute__((noinline)) int mup_bridge_wrap(struct __sk_buff *skb,
					      __u32 local_ip, __u32 bridge_ip,
					      __u32 ports, __u32 ifindex)
{
	void *data = (void *)(long)skb->data;
	void *data_end = (void *)(long)skb->data_end;
	struct mup_iphdr *ipv4 = data + sizeof(struct ethhdr);
	__u8 *wrapper;
	__u32 mtu = 0;
	__be32 source;
	__be32 destination;
	__u16 total_length;
	__u8 protocol;

	if ((void *)(ipv4 + 1) > data_end)
		return MUP_DROP_MALFORMED_IPV4;
	source = ipv4->source;
	destination = ipv4->destination;
	protocol = ipv4->protocol;
	total_length = mup_read_be16((const __u8 *)&ipv4->total_length);
	if (total_length > 0xffff - MUP_BRIDGE_OVERHEAD)
		return MUP_DROP_BRIDGE_SIZE;
	if (bpf_check_mtu(skb, ifindex, &mtu, MUP_BRIDGE_OVERHEAD, 0))
		return MUP_DROP_BRIDGE_SIZE;
	if (bpf_skb_adjust_room(skb, MUP_BRIDGE_OVERHEAD, BPF_ADJ_ROOM_NET, 0))
		return MUP_DROP_BRIDGE_SIZE;
	data = (void *)(long)skb->data;
	data_end = (void *)(long)skb->data_end;
	ipv4 = data + sizeof(struct ethhdr);
	wrapper = (__u8 *)(ipv4 + 1);
	if (wrapper + MUP_BRIDGE_OVERHEAD > (__u8 *)data_end)
		return MUP_DROP_MAP_INVARIANT;
	ipv4->protocol = MUP_IPPROTO_UDP;
	ipv4->source = local_ip;
	ipv4->destination = bridge_ip;
	mup_write_be16(&ipv4->total_length, total_length + MUP_BRIDGE_OVERHEAD);
	mup_refresh_ipv4_checksum(ipv4);
	/* The outer UDP length is the old IPv4 total length. */
	mup_write_be16((__be16 *)wrapper, (ports >> 16) ? ports >> 16 : ports);
	mup_write_be16((__be16 *)(wrapper + 2), ports);
	mup_write_be16((__be16 *)(wrapper + 4), total_length);
	wrapper[6] = 0;
	wrapper[7] = 0;
	wrapper[8] = MUP_BRIDGE_MAGIC_0;
	wrapper[9] = MUP_BRIDGE_MAGIC_1;
	wrapper[10] = MUP_BRIDGE_VERSION;
	wrapper[11] = protocol;
	__builtin_memcpy(wrapper + 12, &source, sizeof(source));
	__builtin_memcpy(wrapper + 16, &destination, sizeof(destination));
	return MUP_DROP_NONE;
}

/*
 * mup_bridge_echo turns the UDP wrapper that mup_bridge_wrap just built into
 * an ICMP Echo Request, so a reflector answers it to the bridge. The UDP
 * destination port becomes the identifier, which picks the entry of the
 * bridge, and the UDP source port becomes the sequence. The bridge header
 * stays in place as the start of the Echo payload, so the overhead stays
 * MUP_BRIDGE_OVERHEAD. The reflector checks the ICMP checksum. The inner
 * packet is an ICMP message with a valid checksum, and its words sum to
 * 0xffff, which adds nothing in one's complement. So the checksum of the Echo
 * Request is the checksum of its 20 wrapper bytes alone. The inner packet does
 * not change, so mup_bridge_unwrap restores it. The verifier checks this
 * global function once for all callers.
 */
__attribute__((noinline)) int mup_bridge_echo(struct __sk_buff *skb)
{
	void *data = (void *)(long)skb->data;
	void *data_end = (void *)(long)skb->data_end;
	struct mup_iphdr *ipv4 = data + sizeof(struct ethhdr);
	__u8 *wrapper = (__u8 *)(ipv4 + 1);
	__u8 sequence_high;
	__u8 sequence_low;
	__u32 sum = 0;

	if (wrapper + MUP_BRIDGE_OVERHEAD > (__u8 *)data_end)
		return MUP_DROP_BRIDGE_PACKET;
	if (ipv4->protocol != MUP_IPPROTO_UDP)
		return MUP_DROP_BRIDGE_PACKET;
	sequence_high = wrapper[0];
	sequence_low = wrapper[1];
	wrapper[4] = wrapper[2];
	wrapper[5] = wrapper[3];
	wrapper[6] = sequence_high;
	wrapper[7] = sequence_low;
	wrapper[0] = MUP_ICMP_ECHO_REQUEST;
	wrapper[1] = 0;
	wrapper[2] = 0;
	wrapper[3] = 0;
#pragma clang loop unroll(full)
	for (int offset = 0; offset < MUP_BRIDGE_OVERHEAD; offset += 2)
		sum += mup_read_be16(wrapper + offset);
	mup_write_be16((__be16 *)(wrapper + 2), ~mup_csum_fold(sum));
	ipv4->protocol = MUP_IPPROTO_ICMP;
	mup_refresh_ipv4_checksum(ipv4);
	return MUP_DROP_NONE;
}

/*
 * mup_bridge_unwrap removes the wrapper of a MUP bridge, the UDP form or the
 * ICMP Echo form. It writes the protocol and the addresses of the bridge
 * header into the IPv4 header, and removes the 20 bytes after it. The caller
 * checks the wrapper first. The function returns a drop reason.
 */
__attribute__((noinline)) int mup_bridge_unwrap(struct __sk_buff *skb)
{
	void *data;
	void *data_end;
	struct mup_iphdr *ipv4;
	__u8 *wrapper;
	__u16 total_length;

	if (skb->len < sizeof(struct ethhdr) + sizeof(struct mup_iphdr) +
			       MUP_BRIDGE_OVERHEAD + 8 ||
	    bpf_skb_pull_data(skb, sizeof(struct ethhdr) +
					   sizeof(struct mup_iphdr) +
					   MUP_BRIDGE_OVERHEAD))
		return MUP_DROP_BRIDGE_PACKET;
	data = (void *)(long)skb->data;
	data_end = (void *)(long)skb->data_end;
	ipv4 = data + sizeof(struct ethhdr);
	wrapper = (__u8 *)(ipv4 + 1);
	if (wrapper + MUP_BRIDGE_OVERHEAD > (__u8 *)data_end)
		return MUP_DROP_BRIDGE_PACKET;
	total_length = mup_read_be16((const __u8 *)&ipv4->total_length);
	if (total_length < sizeof(*ipv4) + MUP_BRIDGE_OVERHEAD + 8)
		return MUP_DROP_BRIDGE_PACKET;
	ipv4->protocol = wrapper[11];
	__builtin_memcpy(&ipv4->source, wrapper + 12, sizeof(ipv4->source));
	__builtin_memcpy(&ipv4->destination, wrapper + 16,
			 sizeof(ipv4->destination));
	mup_write_be16(&ipv4->total_length, total_length - MUP_BRIDGE_OVERHEAD);
	mup_refresh_ipv4_checksum(ipv4);
	if (bpf_skb_adjust_room(skb, -MUP_BRIDGE_OVERHEAD, BPF_ADJ_ROOM_NET, 0))
		return MUP_DROP_BRIDGE_PACKET;
	return MUP_DROP_NONE;
}

/* MUP accepts no IPv4 options, so the payload offset is fixed. */
#define MUP_PAYLOAD_OFFSET \
	(sizeof(struct ethhdr) + sizeof(struct mup_iphdr) + 8)

/* A csum_partial sum in memory order, as big-endian 16-bit words. */
static __always_inline __u32 mup_wsum_be16(__u32 wsum)
{
	__u16 folded = mup_csum_fold(wsum);

#if __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
	return (__u16)((folded >> 8) | (folded << 8));
#else
	return folded;
#endif
}

/*
 * mup_payload_sum_of returns the one's complement sum of the transport
 * payload of a packet without IPv4 options, as big-endian 16-bit words, or a
 * negative value. The payload can be in page fragments, so the function
 * copies it to a scratch buffer, chunk by chunk, and bpf_csum_diff sums each
 * chunk. The verifier checks this global function once for all callers.
 */
__attribute__((noinline)) int mup_payload_sum_of(struct __sk_buff *skb,
						  __u32 length)
{
	struct csum_scratch *scratch;
	__u32 offset = MUP_PAYLOAD_OFFSET;
	__u32 key = 0;
	__u32 tail = 0;
	__s64 wsum = 0;

	scratch = bpf_map_lookup_elem(&csum_scratch, &key);
	if (!scratch || length > MUP_CSUM_CHUNK * MUP_CSUM_CHUNKS)
		return -1;
	/* A bounded loop: the verifier walks each of its iterations. */
	for (int index = 0; index < MUP_CSUM_CHUNKS; index++) {
		if (length < MUP_CSUM_CHUNK)
			break;
		if (bpf_skb_load_bytes(skb, offset, scratch->bytes,
				       MUP_CSUM_CHUNK))
			return -1;
		wsum = bpf_csum_diff(0, 0, (__be32 *)scratch->bytes,
				     MUP_CSUM_CHUNK, (__u32)wsum);
		if (wsum < 0)
			return -1;
		offset += MUP_CSUM_CHUNK;
		length -= MUP_CSUM_CHUNK;
	}
	/* The rest is shorter than a chunk, so its bits give the parts. */
#pragma clang loop unroll(full)
	for (__u32 size = MUP_CSUM_CHUNK / 2; size >= 4; size /= 2) {
		if (!(length & size))
			continue;
		if (bpf_skb_load_bytes(skb, offset, scratch->bytes, size))
			return -1;
		wsum = bpf_csum_diff(0, 0, (__be32 *)scratch->bytes, size,
				     (__u32)wsum);
		if (wsum < 0)
			return -1;
		offset += size;
	}
	if (length & 2) {
		if (bpf_skb_load_bytes(skb, offset, scratch->bytes, 2))
			return -1;
		tail += mup_read_be16(scratch->bytes);
		offset += 2;
	}
	if (length & 1) {
		if (bpf_skb_load_bytes(skb, offset, scratch->bytes, 1))
			return -1;
		tail += (__u32)scratch->bytes[0] << 8;
	}
	return mup_wsum_be16((__u32)wsum) + tail;
}

/*
 * rewrite_icmp_partial rewrites a packet that still has CHECKSUM_PARTIAL
 * into ICMP, and computes the ICMP checksum itself. Some devices, for
 * example vmxnet3, do not complete the partial checksum of an ICMP packet,
 * and the packet then leaves with a checksum of zero. The sequence stays
 * zero. A device that completes the checksum writes the sum of a valid
 * message, 0 or 0xffff, into the sequence, and the checksum stays valid.
 */
static __always_inline int rewrite_icmp_partial(struct __sk_buff *skb,
						struct mup_packet *packet,
						__be32 source_ip,
						__be32 destination_ip,
						__u8 type, __u16 identifier,
						__u32 peer_token)
{
	int payload_sum;

	if (mup_rewrite_icmp_partial(packet, source_ip, destination_ip, type,
				     identifier, peer_token))
		return -1;
	payload_sum = mup_payload_sum_of(skb, packet->payload_length);
	if (payload_sum < 0)
		return -1;
	mup_finish_rewrite(packet, (__u32)payload_sum);
	return 0;
}

/*
 * complete_udp_checksum gives a UDP packet with a checksum of zero its
 * computed checksum, so that the rewrites can update it. IPv4 lets a sender
 * send zero for no checksum. Some NAT devices also write zero for a computed
 * checksum of zero, where RFC 768 says 0xffff, so about 1 packet in 65536
 * of their flows has it. MUP cannot derive a payload sum from zero, so it
 * computes the sum from the payload. A packet with another checksum, or an
 * ICMP packet, stays as it is.
 */
static __always_inline int complete_udp_checksum(struct __sk_buff *skb,
						 struct mup_packet *packet)
{
	int payload_sum;

	if (packet->transport != MUP_TRANSPORT_UDP || mup_l4_checksum(packet))
		return 0;
	payload_sum = mup_payload_sum_of(skb, packet->payload_length);
	if (payload_sum < 0)
		return -1;
	mup_write_l4_checksum(packet,
			      ~mup_csum_fold((__u32)payload_sum +
					     mup_l4_header_sum(packet)));
	return 0;
}

/*
 * A partial packet came from a local socket and still has CHECKSUM_PARTIAL.
 * A UDP rewrite leaves the checksum to the device, and an ICMP rewrite
 * computes it.
 *
 * A path slot with a source range sends each packet from a random value of
 * the range: the UDP source port instead of the listen port, or the ICMP
 * identifier instead of the server port. An ICMP packet then has the tag of
 * the slot in its sequence. A partial ICMP packet keeps the server port and
 * no tag, because a device that completes its checksum overwrites the
 * sequence, and the server finds such a packet by its exact key.
 */
static __always_inline int rewrite_for_path(
	struct __sk_buff *skb,
	struct mup_packet *packet,
	__u16 listen_port,
	const struct path_config_v1 *path,
	__u32 index,
	__u32 peer_token,
	int partial)
{
	struct path_src_v1 *src;
	__u32 key = index & 7;
	__u16 first = 0;
	__u16 last = 0;
	__u16 source_port;

	src = bpf_map_lookup_elem(&client_path_src, &key);
	if (src) {
		first = src->first;
		last = src->last;
	}
	if (path->transport == MUP_TRANSPORT_UDP) {
		source_port = mup_src_pick(first, last, listen_port);
		if (partial)
			return mup_rewrite_udp_partial(packet, path->source_ip,
						       path->destination_ip,
						       source_port,
						       path->server_port,
						       peer_token);
		return mup_rewrite_udp(packet, path->source_ip,
				       path->destination_ip,
				       source_port,
				       path->server_port);
	}
	if (path->transport == MUP_TRANSPORT_ICMP && partial)
		return rewrite_icmp_partial(skb, packet, path->source_ip,
					    path->destination_ip,
					    MUP_ICMP_ECHO_REQUEST,
					    path->server_port, peer_token);
	if (path->transport == MUP_TRANSPORT_ICMP) {
		__u16 identifier = path->server_port;
		__u32 sequence = peer_token;

		if (mup_src_has(first, last)) {
			identifier = mup_src_random(first, last);
			sequence = MUP_ICMP_SEQUENCE(key + 1, peer_token);
		}
		return mup_rewrite_icmp(packet, path->source_ip,
					path->destination_ip,
					MUP_ICMP_ECHO_REQUEST, identifier,
					(__u16)sequence);
	}
	return -2;
}

static __always_inline int prepare_clone_l2(
	struct __sk_buff *skb,
	const struct mup_packet *packet,
	__u32 expected_ifindex)
{
	struct send_scratch_layout *scratch;
	struct bpf_fib_lookup *fib;
	__u32 scratch_key = 0;

	scratch = bpf_map_lookup_elem(&send_scratch, &scratch_key);
	if (!scratch)
		return MUP_DROP_MAP_INVARIANT;
	fib = &scratch->fib;
	__builtin_memset(fib, 0, sizeof(*fib));
	fib->family = AF_INET;
	fib->l4_protocol = packet->ipv4->protocol;
	fib->tot_len = mup_read_be16((const __u8 *)&packet->ipv4->total_length);
	fib->ifindex = expected_ifindex;
	fib->tos = packet->ipv4->tos;
	fib->ipv4_src = packet->ipv4->source;
	fib->ipv4_dst = packet->ipv4->destination;
	if (packet->transport == MUP_TRANSPORT_UDP) {
		struct mup_udphdr *udp = packet->l4;

		fib->sport = udp->source;
		fib->dport = udp->destination;
	}
	if (bpf_fib_lookup(skb, fib, sizeof(*fib),
			   BPF_FIB_LOOKUP_OUTPUT) != BPF_FIB_LKUP_RET_SUCCESS)
		return MUP_DROP_FIB;
	if (fib->ifindex != expected_ifindex)
		return MUP_DROP_FIB;

#pragma clang loop unroll(full)
	for (int index = 0; index < 6; index++) {
		packet->ethernet->source[index] = fib->smac[index];
		packet->ethernet->destination[index] = fib->dmac[index];
	}
	return MUP_DROP_NONE;
}

#define MUP_BURST_SENT 0
#define MUP_BURST_SKIPPED 1
#define MUP_BURST_FAILED 2

/*
 * mup_burst_clone sends a copy of a burst packet on path slot index. Bits 0 to
 * 15 of ports are the listen port, and bits 16 to 20 the member code that the
 * bandwidth limit chose for the copy, or 0. A BPF function has at most five
 * arguments.
 */
__attribute__((noinline)) int mup_burst_clone(struct __sk_buff *skb, __u32 index,
					      __u32 ports, __u32 peer_token,
					      __u32 partial)
{
	__u32 listen_port = ports & 0xffff;
	__u32 member_code = (ports >> 16) & 0x1f;
	struct mup_packet packet = {};
	struct path_config_v1 *mapped_path;
	struct path_config_v1 path = {};
	int result;

	if (index >= 8)
		return MUP_BURST_SKIPPED;
	if (parse_ipv4_l4(skb, &packet) != MUP_DROP_NONE)
		return MUP_BURST_FAILED;
	mapped_path = bpf_map_lookup_elem(&path_config, &index);
	if (!mapped_path || !mapped_path->destination_ip ||
	    !mapped_path->ifindex || mapped_path->transport > MUP_TRANSPORT_ICMP)
		return MUP_BURST_SKIPPED;
	path = *mapped_path;
	apply_up_reflect(index, &path, peer_token, member_code);
	result = rewrite_for_path(skb, &packet, (__u16)listen_port, &path,
				  index, peer_token, partial);
	if (result) {
		count_reason(result == -2 ? MUP_DROP_TRANSPORT : MUP_DROP_CHECKSUM);
		return MUP_BURST_FAILED;
	}
	/*
	 * The rewrite succeeded, so the copy counts on its path. A copy that the
	 * FIB or the neighbor then refuses counts too, so the measurement shows
	 * it as loss of the path.
	 */
	mup_count_client_path(index, mup_packet_length(&packet));
	result = prepare_clone_l2(skb, &packet, path.ifindex);
	if (result != MUP_DROP_NONE) {
		count_reason(result);
		return MUP_BURST_SKIPPED;
	}
	if (bpf_clone_redirect(skb, path.ifindex, 0)) {
		count_reason(MUP_DROP_NEIGHBOR);
		return MUP_BURST_SKIPPED;
	}
	return MUP_BURST_SENT;
}

/*
 * burst_client_packet sends a copy of a packet on each usable path of a burst
 * group, and the packet itself on the highest one. When a path of the group
 * has a bandwidth limit, mup_client_plan takes only the paths with room, and
 * a packet that no path has room for is dropped with MUP_DROP_RATE_LIMIT.
 */
static __always_inline int burst_client_packet(
	struct __sk_buff *skb,
	struct mup_packet *packet,
	__u16 listen_port,
	__u32 path_mask,
	__u32 peer_token,
	int partial)
{
	struct path_state_v1 *state;
	struct path_config_v1 *mapped_path;
	struct path_config_v1 path = {};
	__u32 state_key = 0;
	__u32 final_key;
	__u32 healthy_mask;
	__u32 limited = 0;
	__u64 members = 0;
	int final_index = -1;
	int cloned = 0;
	int result;

	state = bpf_map_lookup_elem(&path_state, &state_key);
	if (!state)
		return count_and_drop(skb, MUP_DROP_NO_PATH);
	healthy_mask = state->healthy_mask & path_mask;
	if (!healthy_mask)
		return count_and_drop(skb, MUP_DROP_NO_PATH);

#pragma clang loop unroll(full)
	for (int index = 0; index < 8; index++) {
		__u32 key = index;

		if (!mup_mask_has(healthy_mask, index))
			continue;
		mapped_path = bpf_map_lookup_elem(&path_config, &key);
		if (mapped_path && mapped_path->destination_ip &&
		    mapped_path->ifindex &&
		    mapped_path->transport <= MUP_TRANSPORT_ICMP) {
			final_index = index;
			limited |= mapped_path->limit;
		}
	}
	if (final_index < 0)
		return count_and_drop(skb, MUP_DROP_NO_PATH);
	if (limited) {
		struct send_scratch_layout *scratch;
		__u32 scratch_key = 0;
		int plan;

		plan = mup_client_plan(healthy_mask, MUP_MODE_BURST, peer_token,
				       mup_packet_length(packet));
		if (plan < 0)
			return count_and_drop(skb, (__u32)-plan);
		scratch = bpf_map_lookup_elem(&send_scratch, &scratch_key);
		if (!scratch)
			return count_and_drop(skb, MUP_DROP_MAP_INVARIANT);
		members = scratch->plan_members;
		healthy_mask = plan & 0xff;
		final_index = -1;
#pragma clang loop unroll(full)
		for (int index = 0; index < 8; index++) {
			if (mup_mask_has(healthy_mask, index))
				final_index = index;
		}
		if (final_index < 0)
			return count_and_drop(skb, MUP_DROP_RATE_LIMIT);
	}

#pragma clang loop unroll(full)
	for (int index = 0; index < 8; index++) {
		if (!mup_mask_has(healthy_mask, index) || index == final_index)
			continue;
		result = mup_burst_clone(skb, index,
					 listen_port |
						 (((members >> (index * 8)) & 0x1f)
						  << 16),
					 peer_token, partial);
		if (result == MUP_BURST_FAILED)
			return TC_ACT_SHOT;
		if (result == MUP_BURST_SENT)
			cloned = 1;
	}

	*packet = (struct mup_packet){};
	result = parse_ipv4_l4(skb, packet);
	if (result != MUP_DROP_NONE)
		return cloned ? TC_ACT_SHOT : count_and_drop(skb, result);
	final_key = final_index;
	mapped_path = bpf_map_lookup_elem(&path_config, &final_key);
	if (!mapped_path || !mapped_path->destination_ip ||
	    !mapped_path->ifindex || mapped_path->transport > MUP_TRANSPORT_ICMP)
		return cloned ? TC_ACT_SHOT : count_and_drop(skb, MUP_DROP_NO_PATH);
	path = *mapped_path;
	apply_up_reflect(final_key, &path, peer_token,
			 (members >> ((final_key & 7) * 8)) & 0x1f);
	result = rewrite_for_path(skb, packet, listen_port, &path, final_key,
				  peer_token, partial);
	if (result == -2)
		return count_and_drop(skb, MUP_DROP_TRANSPORT);
	if (result)
		return count_and_drop(skb, MUP_DROP_CHECKSUM);
	mup_count_client_path(final_key, mup_packet_length(packet));
	return redirect_packet(path.ifindex);
}

static __always_inline int same_server_route_key(
	const struct server_route_key_v1 *left,
	const struct server_route_key_v1 *right)
{
	return left->client.advertised_ip == right->client.advertised_ip &&
	       left->client.instance_nonce == right->client.instance_nonce &&
	       left->peer_token == right->peer_token;
}

static __always_inline int same_return_path(
	const struct server_route_value_v1 *left,
	const struct server_route_value_v1 *right)
{
	return left->server_port == right->server_port &&
	       left->transport == right->transport &&
	       left->flags == right->flags &&
	       left->path_id == right->path_id &&
	       left->client_source_ip == right->client_source_ip &&
	       left->server_local_ip == right->server_local_ip &&
	       left->return_ip == right->return_ip &&
	       left->ifindex == right->ifindex &&
	       left->listen_port == right->listen_port &&
	       left->src_first == right->src_first &&
	       left->src_last == right->src_last;
}

/*
 * Downstream packets follow the path of the latest accepted upstream packet,
 * so a client path failover also moves the return path. The reverse entry is
 * replaced as a whole so that a concurrent downstream packet never reads a mix
 * of two paths. Broken pairs are left for the Go invariant repair.
 */
static __always_inline void refresh_server_route(
	struct server_route_value_v1 *existing,
	const struct server_route_key_v1 *route_key,
	const struct server_route_value_v1 *observed,
	__u64 now)
{
	struct server_reverse_value_v1 *current;
	struct server_reverse_value_v1 updated = {};
	__u16 target_port = existing->target_port;

	existing->last_seen_ns = now;
	current = bpf_map_lookup_elem(&server_route_by_port, &target_port);
	if (!current || !same_server_route_key(&current->route_key, route_key) ||
	    same_return_path(&current->route_value, observed))
		return;

	updated.route_key = *route_key;
	updated.route_value = *observed;
	updated.route_value.target_port = target_port;
	updated.route_value.last_seen_ns = now;
	if (bpf_map_update_elem(&server_route_by_port, &target_port, &updated,
				BPF_EXIST))
		return;
	*existing = updated.route_value;
}

static __always_inline int get_or_create_server_route(
	const struct server_route_key_v1 *route_key,
	const struct server_route_value_v1 *observed,
	__u16 reserved_port,
	__u16 *target_port)
{
	struct server_route_value_v1 *existing;
	struct server_reverse_value_v1 reverse = {};
	__u64 now = bpf_ktime_get_ns();
	__u16 allocated = 0;
	__u16 next = 0;
	long update_error;

	existing = bpf_map_lookup_elem(&server_route_by_key, route_key);
	if (existing) {
		*target_port = existing->target_port;
		refresh_server_route(existing, route_key, observed, now);
		return MUP_DROP_NONE;
	}

	if (bpf_map_pop_elem(&free_target_ports, &allocated))
		return MUP_DROP_TARGET_PORT_POOL;
	if (reserved_port && allocated == reserved_port) {
		if (bpf_map_pop_elem(&free_target_ports, &next)) {
			bpf_map_push_elem(&free_target_ports, &allocated, BPF_ANY);
			return MUP_DROP_TARGET_PORT_POOL;
		}
		bpf_map_push_elem(&free_target_ports, &allocated, BPF_ANY);
		allocated = next;
	}
	if (allocated == 0) {
		bpf_map_push_elem(&free_target_ports, &allocated, BPF_ANY);
		return MUP_DROP_MAP_INVARIANT;
	}

	/* The reverse entry holds the new route, so the stack keeps one copy. */
	reverse.route_value = *observed;
	reverse.route_value.target_port = allocated;
	reverse.route_value.last_seen_ns = now;
	update_error = bpf_map_update_elem(&server_route_by_key, route_key,
					   &reverse.route_value, BPF_NOEXIST);
	if (update_error) {
		bpf_map_push_elem(&free_target_ports, &allocated, BPF_ANY);
		existing = bpf_map_lookup_elem(&server_route_by_key, route_key);
		if (!existing)
			return MUP_DROP_MAP_INVARIANT;
		existing->last_seen_ns = now;
		*target_port = existing->target_port;
		return MUP_DROP_NONE;
	}

	reverse.route_key = *route_key;
	update_error = bpf_map_update_elem(&server_route_by_port, &allocated,
					   &reverse, BPF_NOEXIST);
	if (update_error) {
		bpf_map_delete_elem(&server_route_by_key, route_key);
		bpf_map_push_elem(&free_target_ports, &allocated, BPF_ANY);
		return MUP_DROP_MAP_INVARIANT;
	}

	*target_port = allocated;
	return MUP_DROP_NONE;
}

static __always_inline int check_and_record_duplicate(
	const struct server_route_key_v1 *route,
	const struct mup_packet *packet,
	__u64 now)
{
	struct duplicate_key_v1 duplicate = {};
	__u64 *seen;

	if (!mup_payload_fits(packet, sizeof(duplicate.identity)))
		return MUP_DROP_WG_LENGTH;
	duplicate.route = *route;
#pragma clang loop unroll(full)
	for (int index = 0; index < sizeof(duplicate.identity); index++)
		duplicate.identity[index] = packet->payload[index];
	seen = bpf_map_lookup_elem(&duplicate_cache, &duplicate);
	if (seen && now >= *seen && now - *seen < MUP_DUPLICATE_WINDOW_NS)
		return MUP_DROP_DUPLICATE;
	if (bpf_map_update_elem(&duplicate_cache, &duplicate, &now, BPF_ANY))
		return MUP_DROP_MAP_INVARIANT;
	return MUP_DROP_NONE;
}

/*
 * mup_router_bridge_in returns MUP_ROUTER_BRIDGE_PASS for a packet that is
 * not of a router bridge, so the program goes on with it.
 */
#define MUP_ROUTER_BRIDGE_PASS 0x7fff

/* The router bridge of a node, or NULL for a node without one. */
static __always_inline struct router_bridge_v1 *
mup_router_bridge_of(__u32 node)
{
	struct router_bridge_v1 *bridge;
	__u32 index = node & 7;

	bridge = bpf_map_lookup_elem(&router_bridges, &index);
	if (!bridge || !bridge->valid)
		return 0;
	return bridge;
}

/*
 * mup_router_bridge_in handles the packets of the router bridges before the
 * listener lookup of the client ingress. A packet from the source address
 * and a bridge port of a bridge to its target is a forwarded packet to a
 * local target that came back on loopback, and it goes to the next program
 * (the loop guard). A packet from a target to the source address and a
 * bridge port of its bridge is a reply. The reply goes back to the peer of
 * the token of the port from the listen address of the peer. Any other
 * packet passes. The function parses the packet again without a pull, so
 * the packet pointers of the program stay valid, and the verifier checks it
 * once.
 */
__attribute__((noinline)) int mup_router_bridge_in(struct __sk_buff *skb)
{
	struct mup_packet packet = {};
	struct router_bridge_key_v1 key = {};
	struct router_bridge_v1 *bridge;
	struct peer_endpoint_value_v1 *reverse;
	struct peer_token_value_v1 *forward;
	__u32 *node;
	__u32 token;
	__u64 now;
	int partial;
	int result;

	if (parse_ipv4_udp_linear(skb, &packet) != MUP_DROP_NONE)
		return MUP_ROUTER_BRIDGE_PASS;
	if (packet.source_port > MUP_ROUTER_BRIDGE_PORT_BASE) {
		key.ip = packet.ipv4->destination;
		key.port = packet.destination_port;
		node = bpf_map_lookup_elem(&router_bridge_by_target, &key);
		if (node) {
			bridge = mup_router_bridge_of(*node);
			if (bridge && bridge->source_ip == packet.ipv4->source)
				return MUP_TCX_NEXT;
		}
	}
	if (packet.destination_port <= MUP_ROUTER_BRIDGE_PORT_BASE)
		return MUP_ROUTER_BRIDGE_PASS;
	key.ip = packet.ipv4->source;
	key.port = packet.source_port;
	node = bpf_map_lookup_elem(&router_bridge_by_target, &key);
	if (!node)
		return MUP_ROUTER_BRIDGE_PASS;
	bridge = mup_router_bridge_of(*node);
	if (!bridge || bridge->source_ip != packet.ipv4->destination)
		return MUP_ROUTER_BRIDGE_PASS;

	token = packet.destination_port - MUP_ROUTER_BRIDGE_PORT_BASE;
	reverse = bpf_map_lookup_elem(&client_endpoint_by_token, &token);
	if (!reverse || (reverse->node & 7) != (*node & 7))
		return count_and_drop(skb, MUP_DROP_ROUTE_MISS);
	now = bpf_ktime_get_ns();
	reverse->last_seen_ns = now;
	forward = bpf_map_lookup_elem(&client_peer_by_endpoint,
				      &reverse->endpoint);
	if (!forward || forward->peer_token != token)
		return count_and_drop(skb, MUP_DROP_MAP_INVARIANT);
	forward->last_seen_ns = now;
	mup_router_learn(&packet, reverse);
	/* A target on this host answers from a local socket. */
	partial = skb->ifindex == MUP_LOOPBACK_IFINDEX &&
		  mup_udp_is_partial(&packet);
	if (partial)
		result = mup_rewrite_udp_pseudo(&packet,
						reverse->endpoint.local_ip,
						reverse->endpoint.source_ip,
						reverse->endpoint.listen_port,
						reverse->endpoint.source_port);
	else
		result = complete_udp_checksum(skb, &packet) ||
			 mup_rewrite_udp(&packet, reverse->endpoint.local_ip,
					 reverse->endpoint.source_ip,
					 reverse->endpoint.listen_port,
					 reverse->endpoint.source_port);
	if (result)
		return count_and_drop(skb, MUP_DROP_CHECKSUM);
	return redirect_packet(reverse->ifindex);
}

/*
 * mup_router_bridge_forward sends a peer packet of the node with a router
 * bridge to the target of the bridge: from the source address of the bridge
 * and the bridge port of the token of the peer. The WireGuard bytes stay as
 * they are, without a token. A node without a router bridge has no path.
 */
__attribute__((noinline)) int mup_router_bridge_forward(struct __sk_buff *skb,
							__u32 node, __u32 key)
{
	struct mup_packet packet = {};
	struct peer_endpoint_key_v1 endpoint = {};
	struct router_bridge_v1 *bridge;
	__u32 peer_token = 0;
	__u16 source_port;
	int partial;
	int result;

	bridge = mup_router_bridge_of(node);
	if (!bridge)
		return count_and_drop(skb, MUP_DROP_NO_PATH);
	if (parse_ipv4_udp_linear(skb, &packet) != MUP_DROP_NONE)
		return count_and_drop(skb, MUP_DROP_MALFORMED_L4);
	endpoint.source_ip = packet.ipv4->source;
	endpoint.local_ip = packet.ipv4->destination;
	endpoint.source_port = packet.source_port;
	endpoint.listen_port = packet.destination_port;
	/* Only a packet on loopback can still have CHECKSUM_PARTIAL here. */
	partial = skb->ifindex == MUP_LOOPBACK_IFINDEX &&
		  mup_udp_is_partial(&packet);
	if (complete_udp_checksum(skb, &packet))
		return count_and_drop(skb, MUP_DROP_CHECKSUM);
	result = get_or_create_client_route(&endpoint, skb->ifindex, node & 7,
					    key & 0xff, &peer_token);
	if (result != MUP_DROP_NONE)
		return count_and_drop(skb, result);
	if (peer_token == 0 || peer_token > MUP_MAX_PEER_TOKEN)
		return count_and_drop(skb, MUP_DROP_MAP_INVARIANT);
	source_port = MUP_ROUTER_BRIDGE_PORT_BASE + peer_token;
	if (partial)
		result = mup_rewrite_udp_pseudo(&packet, bridge->source_ip,
						bridge->target_ip, source_port,
						bridge->target_port);
	else
		result = mup_rewrite_udp(&packet, bridge->source_ip,
					 bridge->target_ip, source_port,
					 bridge->target_port);
	if (result)
		return count_and_drop(skb, MUP_DROP_CHECKSUM);
	return redirect_packet(bridge->ifindex);
}

SEC("tc")
int mup_client_ingress(struct __sk_buff *skb)
{
	struct mup_packet packet = {};
	struct client_config_v1 *configuration;
	struct path_group_v1 *group;
	struct path_config_v1 *path;
	struct peer_endpoint_key_v1 endpoint = {};
	struct peer_endpoint_value_v1 *reverse;
	struct peer_token_value_v1 *forward;
	struct client_listener_v1 *listener;
	__u32 configuration_key = 0;
	__u32 peer_token = 0;
	__u32 key = 0;
	__u32 node_mask;
	__u32 routed;
	__u32 node;
	__u32 tag = 0;
	int partial;
	int result;

	result = parse_ipv4_l4(skb, &packet);
	if (result != MUP_DROP_NONE)
		return MUP_TCX_NEXT;
	configuration = bpf_map_lookup_elem(&client_config, &configuration_key);
	if (!configuration)
		return MUP_TCX_NEXT;
	if (is_mup_control(&packet))
		return MUP_TCX_NEXT;
	/*
	 * A router bridge uses the ports above MUP_ROUTER_BRIDGE_PORT_BASE
	 * toward its target: a reply of the target comes to one, and a
	 * forwarded packet to a local target comes back from one.
	 */
	if (packet.transport == MUP_TRANSPORT_UDP &&
	    (packet.destination_port > MUP_ROUTER_BRIDGE_PORT_BASE ||
	     packet.source_port > MUP_ROUTER_BRIDGE_PORT_BASE)) {
		result = mup_router_bridge_in(skb);
		if (result != MUP_ROUTER_BRIDGE_PASS)
			return result;
	}

	peer_token = mup_read_peer_token(&packet);
	if (peer_token) {
		if (packet.ipv4->destination != configuration->advertised_ip)
			return MUP_TCX_NEXT;
		if (packet.transport == MUP_TRANSPORT_UDP) {
			if (!mup_find_listener(packet.ipv4->destination,
					       packet.destination_port))
				return MUP_TCX_NEXT;
		} else {
			struct mup_icmphdr *icmp = packet.l4;
			if (icmp->type != MUP_ICMP_ECHO_REPLY || icmp->code != 0)
				return MUP_TCX_NEXT;
			/*
			 * The token is in the WireGuard bytes, so the client
			 * reads only the tag of the sequence.
			 */
			tag = mup_icmp_tag(&packet);
			if (!is_client_icmp_port(&packet, tag))
				return MUP_TCX_NEXT;
		}
		result = validate_wg(&packet, 1, &peer_token);
		if (result != MUP_DROP_NONE) {
			if (packet.transport == MUP_TRANSPORT_ICMP)
				return MUP_TCX_NEXT;
			return count_and_drop(skb, result);
		}
		reverse = bpf_map_lookup_elem(&client_endpoint_by_token, &peer_token);
		if (!reverse)
			return count_and_drop(skb, MUP_DROP_ROUTE_MISS);
		/*
		 * The group of the node of the peer decides which sources can
		 * answer it. A group with egress paths gets every reply on them,
		 * so the egress paths come first, and a reply from a source that
		 * an ingress path shares still counts on its egress path.
		 */
		node = reverse->node & 7;
		group = bpf_map_lookup_elem(&path_groups, &node);
		if (!group)
			return count_and_drop(skb, MUP_DROP_DOWNSTREAM_SOURCE);
		if (!is_client_down_source(&packet, group->down_mask, tag) &&
		    !is_client_downstream_source(&packet, group->path_mask, tag))
			return count_and_drop(skb, MUP_DROP_DOWNSTREAM_SOURCE);
		if (group->flags & MUP_GROUP_FLAG_DEDUP) {
			result = check_client_duplicate(&packet, peer_token);
			if (result != MUP_DROP_NONE)
				return count_and_drop(skb, result);
		}
		reverse->last_seen_ns = bpf_ktime_get_ns();
		forward = bpf_map_lookup_elem(&client_peer_by_endpoint,
					      &reverse->endpoint);
		if (!forward || forward->peer_token != peer_token)
			return count_and_drop(skb, MUP_DROP_MAP_INVARIANT);
		forward->last_seen_ns = reverse->last_seen_ns;
		mup_router_learn(&packet, reverse);
		if (complete_udp_checksum(skb, &packet) ||
		    mup_clear_peer_token(&packet) ||
		    mup_rewrite_udp(&packet, reverse->endpoint.local_ip,
				    reverse->endpoint.source_ip,
				    reverse->endpoint.listen_port,
				    reverse->endpoint.source_port))
			return count_and_drop(skb, MUP_DROP_CHECKSUM);
		return redirect_packet(reverse->ifindex);
	}

	if (packet.transport != MUP_TRANSPORT_UDP)
		return MUP_TCX_NEXT;
	listener = mup_find_listener(packet.ipv4->destination,
				     packet.destination_port);
	if (!listener)
		return MUP_TCX_NEXT;
	node_mask = listener->node_mask;
	routed = listener->routed;
	/* A listener without routing has one node, and each peer goes to it. */
	node = mup_single_node(node_mask);
	if (!routed && !bpf_map_lookup_elem(&path_groups, &node))
		return MUP_TCX_NEXT;
	result = validate_wg(&packet, 0, &peer_token);
	if (result != MUP_DROP_NONE)
		return count_and_drop(skb, result);
	endpoint.source_ip = packet.ipv4->source;
	endpoint.local_ip = packet.ipv4->destination;
	endpoint.source_port = packet.source_port;
	endpoint.listen_port = packet.destination_port;
	if (routed) {
		int routed_node = mup_route_peer(skb, &packet, &endpoint,
						 node_mask, &key);

		if (routed_node < 0)
			return count_and_drop(skb, (__u32)-routed_node);
		node = routed_node & 7;
	}
	group = bpf_map_lookup_elem(&path_groups, &node);
	/*
	 * A node has a group or a router bridge, never both, so a node without
	 * a group sends its peers to its router bridge.
	 */
	if (!group)
		return mup_router_bridge_forward(skb, node, key);
	/* Only a packet on loopback can still have CHECKSUM_PARTIAL here. */
	partial = skb->ifindex == MUP_LOOPBACK_IFINDEX &&
		  mup_udp_is_partial(&packet);
	/* A partial checksum is never zero, so this keeps a partial packet. */
	if (complete_udp_checksum(skb, &packet))
		return count_and_drop(skb, MUP_DROP_CHECKSUM);

	result = get_or_create_client_route(&endpoint, skb->ifindex, node, key,
					    &peer_token);
	if (result != MUP_DROP_NONE)
		return count_and_drop(skb, result);
	/*
	 * Each read of the group mode is a separate value to the verifier, so
	 * one branch must decide the mode. A second read lets the verifier
	 * explore the single path case without a selected path.
	 */
	if (group->mode == MUP_MODE_BURST) {
		if (mup_set_peer_token(&packet, peer_token))
			return count_and_drop(skb, MUP_DROP_MAP_INVARIANT);
		return burst_client_packet(skb, &packet, endpoint.listen_port,
					   group->path_mask, peer_token,
					   partial);
	}
	__u32 selected_index = 0;
	__u32 member_code = 0;
	__u32 reason = MUP_DROP_NO_PATH;
	path = select_client_path(group, peer_token, mup_packet_length(&packet),
				  &selected_index, &member_code, &reason);
	if (!path)
		return count_and_drop(skb, reason);
	struct path_config_v1 selected_path = *path;
	/*
	 * A bridge reflect route wraps the reflected packet for its bridge, so
	 * the bridge emits the spoofed packet that the client cannot send. The
	 * source and the port come from before the reflect, which is the
	 * advertised source and the server port the bridge takes.
	 */
	__be32 reflect_bridge = selected_path.bridge;
	__be32 reflect_source = selected_path.source_ip;
	__u16 reflect_port = selected_path.server_port;
	apply_up_reflect(selected_index, &selected_path, peer_token, member_code);
	if (mup_set_peer_token(&packet, peer_token))
		return count_and_drop(skb, MUP_DROP_MAP_INVARIANT);
	result = rewrite_for_path(skb, &packet, endpoint.listen_port,
				  &selected_path, selected_index, peer_token,
				  partial);
	if (result == -2)
		return count_and_drop(skb, MUP_DROP_TRANSPORT);
	if (result)
		return count_and_drop(skb, MUP_DROP_CHECKSUM);
	/* The wrapper of a bridge adds MUP_BRIDGE_OVERHEAD to the length. */
	__u32 sent_length = mup_packet_length(&packet);
	if (reflect_bridge) {
		int wrap = mup_bridge_wrap(skb, reflect_source, reflect_bridge,
					   reflect_port, selected_path.ifindex);
		if (wrap != MUP_DROP_NONE)
			return count_and_drop(skb, wrap);
		sent_length += MUP_BRIDGE_OVERHEAD;
	}
	mup_count_client_path(selected_index, sent_length);

	return redirect_packet(selected_path.ifindex);
}

/*
 * reflector_flowlet_key writes the key of a flowlet in reflector_flowlets to
 * scratch: the pool of a route has its base and transport, and the pool of a
 * down path has a base and a transport of 0 and its ID.
 */
static __always_inline void
reflector_flowlet_key(struct send_scratch_layout *scratch, __u32 advertised_ip,
		      __u64 instance_nonce, __be32 base, __u32 transport,
		      __u32 path_id, __u32 peer_token)
{
	scratch->flowlet_key.client.advertised_ip = advertised_ip;
	scratch->flowlet_key.client.padding = 0;
	scratch->flowlet_key.client.instance_nonce = instance_nonce;
	scratch->flowlet_key.base = base;
	scratch->flowlet_key.peer_token = peer_token & MUP_MAX_PEER_TOKEN;
	scratch->flowlet_key.transport = transport;
	scratch->flowlet_key.path_id = path_id & 7;
}

/*
 * reflector_flowlet_start returns the start of the peer and the pool in
 * flowlet_key of scratch in the per-packet balance mode: the per-peer hash
 * plus the flowlet offset of the peer. The start modulo the member count is
 * the member. It records the packet in reflector_flowlets, and the first
 * packet of a peer creates its record with the offset 0. The time and the new
 * record wait in scratch, so no value but scratch lives over the helper calls.
 */
static __always_inline __u32
reflector_flowlet_start(struct send_scratch_layout *scratch)
{
	struct flowlet_v1 *flowlet;

	scratch->flowlet.last_ns = bpf_ktime_get_ns();
	scratch->flowlet.offset = 0;
	scratch->flowlet.padding = 0;
	flowlet = bpf_map_lookup_elem(&reflector_flowlets, &scratch->flowlet_key);
	if (!flowlet) {
		bpf_map_update_elem(&reflector_flowlets, &scratch->flowlet_key,
				    &scratch->flowlet, BPF_NOEXIST);
		return mup_peer_hash(MUP_PLAN(scratch, flowlet_key.peer_token));
	}
	return mup_peer_hash(MUP_PLAN(scratch, flowlet_key.peer_token)) +
	       mup_flowlet_step(flowlet, MUP_PLAN(scratch, flowlet.last_ns));
}

/*
 * mup_down_flowlet returns the start of peer peer_token on the pool of a down
 * path in the per-packet balance mode, as reflector_flowlet_start does. The
 * caller writes the key of the down path to key of send_scratch first:
 * down_send_core does for the member choice, and down_path_room does in
 * bucket_key, which shares its place, for the room check of a bandwidth limit
 * per member. Both build the same flowlet key for one reply, so the second
 * call sees no pause and returns the same start. The call takes one argument,
 * because each argument that lives over a call in the server ingress program
 * can need its stack, and that program has none to spare. The verifier checks
 * this global function once.
 */
__attribute__((noinline)) __u32 mup_down_flowlet(__u32 peer_token)
{
	struct send_scratch_layout *scratch;
	__u32 scratch_key = 0;

	scratch = bpf_map_lookup_elem(&send_scratch, &scratch_key);
	if (!scratch)
		return 0;
	reflector_flowlet_key(scratch, MUP_PLAN(scratch, key.client.advertised_ip),
			      MUP_PLAN(scratch, key.client.instance_nonce), 0,
			      0, MUP_PLAN(scratch, key.path_id), peer_token);
	return reflector_flowlet_start(scratch);
}

/*
 * pick_reflector chooses one healthy address from the pool with base base and
 * the transport in bits 0 to 7 of kind, for a peer of a client. The flags of
 * the route are in bits 8 to 15 of kind. The per-peer mode hashes the peer
 * token to a slot, and the per-packet mode adds the flowlet offset of the peer
 * on the pool, so the replies of a peer stay on one slot until it pauses. Both
 * start at a slot and walk to the next healthy slot. It returns 0 when the
 * pool is missing or has no healthy address.
 */
__attribute__((noinline)) __be32 pick_reflector(__be32 base, __u32 kind,
						__u32 peer_token,
						__u32 advertised_ip,
						__u64 instance_nonce)
{
	struct reflector_key_v1 key = {};
	struct reflector_pool_v1 *pool;
	__u32 count;
	__u32 slot;
	__u32 min_dist;

	key.base = base;
	key.transport = kind & 0xff;
	/*
	 * The flowlet comes before the pool lookup, so the pointer to the pool
	 * does not live over its helper calls.
	 */
	if ((kind >> 8) & MUP_FLAG_BALANCE_PER_PACKET) {
		struct send_scratch_layout *scratch;
		__u32 scratch_key = 0;

		scratch = bpf_map_lookup_elem(&send_scratch, &scratch_key);
		if (!scratch)
			return 0;
		reflector_flowlet_key(scratch, advertised_ip, instance_nonce,
				      base, kind & 0xff, 0, peer_token);
		slot = reflector_flowlet_start(scratch);
	} else {
		slot = mup_peer_hash(peer_token);
	}
	pool = bpf_map_lookup_elem(&reflector_pools, &key);
	if (!pool)
		return 0;
	count = pool->count;
	if (count == 0 || count > MUP_MAX_POOL)
		return 0;
	slot %= count;
	/*
	 * Pick the healthy reflector at slot, or the next healthy one after it.
	 * The loop is unrolled so the array index is a compile-time constant, and
	 * mup_mask64_has hides the healthy bit from the verifier. Both keep the
	 * verifier cost low. The distance from slot avoids a modulo by a runtime
	 * count.
	 */
	min_dist = count;
	__be32 chosen = 0;
#pragma clang loop unroll(full)
	for (int index = 0; index < MUP_MAX_POOL; index++) {
		__u32 dist;

		if ((__u32)index >= count || !mup_mask64_has(pool->healthy_mask, index))
			continue;
		dist = (__u32)index >= slot ? (__u32)index - slot :
					      (__u32)index + count - slot;
		if (dist < min_dist) {
			min_dist = dist;
			chosen = pool->addresses[index];
		}
	}
	return chosen;
}

/*
 * The meta argument of mup_down_send packs the listen port in bits 0 to 15,
 * the down path ID in bits 16 to 18, the flags below, the peer token in bits
 * 22 to 33, and in bits 34 to 38 the member code that the bandwidth limit
 * chose: 0 for the normal member choice, or the member index plus one. A BPF
 * function has at most five arguments.
 */
#define MUP_DOWN_META_PARTIAL (1ULL << 19)
#define MUP_DOWN_META_CLONE (1ULL << 20)
#define MUP_DOWN_META_EGRESS (1ULL << 21)
#define MUP_DOWN_META_TOKEN_SHIFT 22
#define MUP_DOWN_META_MEMBER_SHIFT 34

/* The bucket of member member of a down path, or room when it is missing. */
static __always_inline int down_bucket_take(struct send_scratch_layout *scratch,
					    __u32 member)
{
	struct rate_bucket_v1 *bucket;

	scratch->bucket_key.member = member;
	bucket = bpf_map_lookup_elem(&server_rate_buckets, &scratch->bucket_key);
	return !bucket || mup_bucket_take(bucket, MUP_PLAN(scratch, plan_cost),
					  MUP_PLAN(scratch, plan_now));
}

/*
 * down_path_room decides whether down path path_id of a client has room for a
 * reply of bytes bytes, and takes the bytes from the bucket that has room. A
 * path through a bridge counts MUP_BRIDGE_OVERHEAD more. It returns -1
 * without room, 0 for a path without a limit or with one bucket, and the
 * member index plus one for a limit per member of a pool. The member choice
 * starts at the member that down_send_core picks, and goes on in the order of
 * the members while a member has no room. A path with a single return IP uses
 * the bucket of member 0. The key goes into send_scratch.
 * The client key, the size of the reply, the token and the time come from the
 * plan values in scratch, so they need no stack.
 */
static __always_inline int down_path_room(struct send_scratch_layout *scratch,
					  __u32 path_id)
{
	struct down_path_v1 *path;
	__u32 count;
	__u8 limit;

	__builtin_memset(&scratch->bucket_key, 0, sizeof(scratch->bucket_key));
	scratch->bucket_key.client.advertised_ip = MUP_PLAN(scratch, plan_ip);
	scratch->bucket_key.client.instance_nonce = MUP_PLAN(scratch, plan_nonce);
	scratch->bucket_key.path_id = path_id & 7;
	path = bpf_map_lookup_elem(&server_down_paths, &scratch->bucket_key);
	if (!path)
		return 0;
	limit = path->limit;
	if (!(limit & (MUP_LIMIT_PATH | MUP_LIMIT_MEMBER)))
		return 0;
	scratch->plan_cost = MUP_PLAN(scratch, plan_bytes);
	if (path->flags & MUP_FLAG_BRIDGE)
		scratch->plan_cost += MUP_BRIDGE_OVERHEAD;
	if ((limit & MUP_LIMIT_PATH) || !(path->flags & MUP_FLAG_RETURN_POOL))
		return down_bucket_take(scratch, 0) ? 0 : -1;
	count = path->count & 31;
	/* down_send_core drops the reply of a pool without members. */
	if (count == 0 || count > MUP_MAX_POOL)
		return 0;
	/*
	 * The walk keeps its place in scratch, because a value in a register
	 * goes to the stack at each helper call. The start is the one of
	 * down_send_core: the hash of the peer token, plus the flowlet offset
	 * in the per-packet mode, with the same flowlet key.
	 */
	scratch->plan_count = count;
	if (path->flags & MUP_FLAG_BALANCE_PER_PACKET)
		scratch->plan_walk =
			mup_down_flowlet(MUP_PLAN(scratch, plan_token));
	else
		scratch->plan_walk = mup_peer_hash(MUP_PLAN(scratch, plan_token));
	scratch->plan_walk = MUP_PLAN(scratch, plan_walk) %
			     MUP_PLAN(scratch, plan_count);
	/*
	 * The loop is not unrolled, so the function holds one copy of the
	 * bucket code. Its bound is the constant MUP_MAX_POOL, which the
	 * verifier can see: a step past the list is skipped, not a break, so
	 * the compiler does not replace the bound with the count.
	 */
#pragma clang loop unroll(disable)
	for (__u32 step = 0; step < MUP_MAX_POOL; step++) {
		__u32 member;

		if (step >= MUP_PLAN(scratch, plan_count))
			continue;
		member = MUP_PLAN(scratch, plan_walk) + step;
		if (member >= MUP_PLAN(scratch, plan_count))
			member -= MUP_PLAN(scratch, plan_count);
		member &= MUP_MAX_POOL - 1;
		scratch->plan_best = member;
		if (down_bucket_take(scratch, member))
			return MUP_PLAN(scratch, plan_best) + 1;
	}
	return -1;
}

/*
 * mup_down_plan picks the down paths of a reply of bytes bytes in the down
 * group of listen port listen_port of a client, when a usable path of the
 * group has a bandwidth limit or the group has a preferred path or weights.
 * The failover mode takes the preferred path first, if the group has one and
 * it is usable, and then the paths by ID, and uses the first one with room.
 * The balancer mode takes the path of the hash first, and then the others by
 * ID. When every usable path has a limit and the group has weights, the hash
 * shares the peers by the weights, and otherwise it is the hash of
 * send_down_reply. The burst mode takes every usable path with room.
 *
 * It returns the mask of the paths, with their member codes in plan_members of
 * send_scratch, or a negative drop reason: -MUP_DROP_RATE_LIMIT when no path
 * has room. The caller writes the inputs to send_scratch: plan_ip, plan_nonce,
 * plan_listen, plan_token and plan_bytes. The function has no arguments and
 * keeps its running values in send_scratch too, because the server ingress
 * program leaves only 48 bytes of stack to a function that it calls. The
 * verifier checks this global function once.
 */
__attribute__((noinline)) int mup_down_plan(void)
{
	struct send_scratch_layout *scratch;
	struct down_group_v1 *down;
	__u32 scratch_key = 0;

	scratch = bpf_map_lookup_elem(&send_scratch, &scratch_key);
	if (!scratch)
		return -MUP_DROP_MAP_INVARIANT;
	scratch->plan_members = 0;
	__builtin_memset(&scratch->group_key, 0, sizeof(scratch->group_key));
	scratch->group_key.client.advertised_ip = MUP_PLAN(scratch, plan_ip);
	scratch->group_key.client.instance_nonce = MUP_PLAN(scratch, plan_nonce);
	scratch->group_key.listen_port = MUP_PLAN(scratch, plan_listen);
	down = bpf_map_lookup_elem(&server_down_groups, &scratch->group_key);
	if (!down)
		return -MUP_DROP_NO_PATH;
	scratch->plan_usable = (__u32)down->path_mask & (__u32)down->healthy_mask;
	if (!MUP_PLAN(scratch, plan_usable))
		return -MUP_DROP_NO_PATH;
	scratch->plan_limit = down->limit_mask & MUP_PLAN(scratch, plan_usable);
	scratch->plan_first = 8;
	scratch->plan_mode = down->mode;
	/*
	 * The plan copies what it needs from the group entry, so the pointer
	 * to the entry does not stay on the stack over the loops.
	 */
	scratch->plan_flags = down->flags;
	scratch->plan_preferred = down->preferred & 7;
	__builtin_memcpy(scratch->plan_weights, down->weights,
			 sizeof(scratch->plan_weights));

	if (MUP_PLAN(scratch, plan_mode) == MUP_MODE_BALANCER) {
		scratch->plan_weighted =
			(MUP_PLAN(scratch, plan_flags) & MUP_DOWN_GROUP_WEIGHTED) &&
			MUP_PLAN(scratch, plan_limit) == MUP_PLAN(scratch, plan_usable);
		scratch->plan_count = 0;
		scratch->plan_total = 0;
		/*
		 * These loops are not unrolled. Eight copies of their body need
		 * more registers than the program has, and the rest then goes
		 * to the stack.
		 */
#pragma clang loop unroll(disable)
		for (__u32 index = 0; index < 8; index++) {
			if (!((MUP_PLAN(scratch, plan_usable) >> index) & 1))
				continue;
			scratch->plan_count += 1;
			scratch->plan_total += scratch->plan_weights[index & 7];
		}
		if (!MUP_PLAN(scratch, plan_total))
			scratch->plan_weighted = 0;
		/*
		 * Without weights the hash is the one of send_down_reply, so
		 * the group keeps the placement of its peers. plan_best holds
		 * the point of the hash in the shares.
		 */
		scratch->plan_best = MUP_PLAN(scratch, plan_token) * 0x9e3779b1U ^
				     MUP_PLAN(scratch, plan_usable) * 0x85ebca6bU;
		scratch->plan_best ^= MUP_PLAN(scratch, plan_best) >> 16;
		if (MUP_PLAN(scratch, plan_weighted))
			scratch->plan_best %= MUP_PLAN(scratch, plan_total);
		else
			scratch->plan_best %= MUP_PLAN(scratch, plan_count);
		scratch->plan_walk = 0;
#pragma clang loop unroll(disable)
		for (__u32 index = 0; index < 8; index++) {
			if (!((MUP_PLAN(scratch, plan_usable) >> index) & 1))
				continue;
			if (MUP_PLAN(scratch, plan_weighted))
				scratch->plan_walk += scratch->plan_weights[index & 7];
			else
				scratch->plan_walk += 1;
			if (MUP_PLAN(scratch, plan_first) == 8 &&
			    MUP_PLAN(scratch, plan_best) < MUP_PLAN(scratch, plan_walk))
				scratch->plan_first = index;
		}
	} else if (MUP_PLAN(scratch, plan_mode) != MUP_MODE_BURST &&
		   (MUP_PLAN(scratch, plan_flags) & MUP_DOWN_GROUP_PREFERRED)) {
		__u32 preferred = MUP_PLAN(scratch, plan_preferred) & 7;

		if ((MUP_PLAN(scratch, plan_usable) >> preferred) & 1)
			scratch->plan_first = preferred;
	}
	scratch->plan_now = bpf_ktime_get_ns();

	/*
	 * One loop serves the three modes, so the function holds one copy of
	 * the room check. Round 0 is the first choice: the path of the hash, or
	 * the preferred path. Rounds 1 to 8 are the usable paths by their ID.
	 * The burst mode has no first choice and collects every path with room.
	 */
	scratch->plan_mask = 0;
#pragma clang loop unroll(disable)
	for (__u32 round = 0; round < 9; round++) {
		__u32 index = round ? round - 1 : MUP_PLAN(scratch, plan_first);
		int code = 0;

		if (index > 7)
			continue;
		if (round && index == MUP_PLAN(scratch, plan_first))
			continue;
		if (!((MUP_PLAN(scratch, plan_usable) >> index) & 1))
			continue;
		if ((MUP_PLAN(scratch, plan_limit) >> index) & 1)
			code = down_path_room(scratch, index);
		if (code < 0)
			continue;
		if (MUP_PLAN(scratch, plan_mode) != MUP_MODE_BURST) {
			scratch->plan_members = (__u64)(code & 0x1f) << (index * 8);
			return 1U << index;
		}
		scratch->plan_mask |= 1U << index;
		scratch->plan_members |= (__u64)(code & 0x1f) << (index * 8);
	}
	if (MUP_PLAN(scratch, plan_mask))
		return MUP_PLAN(scratch, plan_mask) & 0xff;
	return -MUP_DROP_RATE_LIMIT;
}

/*
 * down_send_core rewrites a reply of the target for one down path of a client
 * and sends it. A direct path sends from the server address of the path. A
 * path with a return IP or a pool reflects the reply as the other modes do.
 * With MUP_DOWN_META_CLONE, it sends a copy, returns one of the MUP_BURST_*
 * values, and the caller keeps the packet. Otherwise it returns the verdict.
 *
 * A partial reply on an ICMP path needs the sum of its payload. The caller
 * computes it once in payload_sum, because a call from here to
 * mup_payload_sum_of makes the stack of the server program too deep. It is
 * the sum of the payload before the peer token, whose reserved bytes are
 * zero, so the rewrite adds the token to it. The
 * function parses the packet again into packet, because a clone invalidates
 * the packet pointers.
 */
static __always_inline int down_send_core(struct __sk_buff *skb,
					  struct mup_packet *packet,
					  __u32 advertised_ip,
					  __u64 instance_nonce, __u64 meta,
					  __u32 payload_sum)
{
	struct send_scratch_layout *scratch;
	struct down_path_v1 *mapped;
	__u32 clone = (meta & MUP_DOWN_META_CLONE) != 0;
	__u32 partial = (meta & MUP_DOWN_META_PARTIAL) != 0;
	__u32 peer_token = (meta >> MUP_DOWN_META_TOKEN_SHIFT) & MUP_MAX_PEER_TOKEN;
	__u32 member_code = (meta >> MUP_DOWN_META_MEMBER_SHIFT) & 0x1f;
	__u16 listen_port = meta & 0xffff;
	__u32 scratch_key = 0;
	__be32 member = 0;
	__be32 via_member = 0;
	__be32 source_ip;
	__be32 destination_ip;
	__u32 reason = MUP_DROP_NONE;
	__u32 ifindex;
	__u32 count;
	__u32 slot;
	__u16 server_port;
	__u16 source_port;
	__u8 transport;
	__u8 flags;
	__u8 type;
	int result;

	*packet = (struct mup_packet){};
	if (parse_ipv4_l4(skb, packet) != MUP_DROP_NONE)
		return clone ? MUP_BURST_FAILED : TC_ACT_SHOT;
	scratch = bpf_map_lookup_elem(&send_scratch, &scratch_key);
	if (!scratch) {
		reason = MUP_DROP_MAP_INVARIANT;
		goto fail;
	}
	__builtin_memset(&scratch->key, 0, sizeof(scratch->key));
	scratch->key.client.advertised_ip = advertised_ip;
	scratch->key.client.instance_nonce = instance_nonce;
	scratch->key.path_id = (meta >> 16) & 7;
	mapped = bpf_map_lookup_elem(&server_down_paths, &scratch->key);
	if (!mapped || !mapped->server_ip || !mapped->ifindex) {
		reason = MUP_DROP_NO_PATH;
		goto fail;
	}
	flags = mapped->flags;
	transport = mapped->transport;
	server_port = mapped->server_port;
	ifindex = mapped->ifindex;
	/*
	 * A path with a source range sends each reply from a random value of
	 * the range, and an ICMP reply has the tag of the down path. The wrapper
	 * of a bridge path takes the same value as its source port. A partial
	 * ICMP reply keeps the server port and no tag, because a device that
	 * completes its checksum overwrites the sequence.
	 */
	source_port = server_port;
	if (mup_src_has(mapped->src_first, mapped->src_last))
		source_port = mup_src_random(mapped->src_first, mapped->src_last);
	if (flags & MUP_FLAG_RETURN_POOL) {
		count = mapped->count;
		if (count == 0 || count > MUP_MAX_POOL) {
			reason = MUP_DROP_NO_PATH;
			goto fail;
		}
		/*
		 * A limit per member chose the member already, and recorded
		 * the packet in the flowlet of the peer. Otherwise the per-peer
		 * mode hashes the peer token to a member, and the per-packet
		 * mode takes the start of the flowlet of the peer, so the
		 * replies of a peer stay on one member until it pauses. The
		 * key of the path is still in scratch for mup_down_flowlet.
		 */
		if (member_code)
			slot = member_code - 1;
		else if (flags & MUP_FLAG_BALANCE_PER_PACKET)
			slot = mup_down_flowlet(peer_token) % count;
		else
			slot = mup_peer_hash(peer_token) % count;
#pragma clang loop unroll(full)
		for (int index = 0; index < MUP_MAX_POOL; index++) {
			if ((__u32)index == slot)
				member = mapped->members[index];
		}
		if (!member) {
			reason = MUP_DROP_NO_PATH;
			goto fail;
		}
	} else if (flags & MUP_FLAG_RETURN_IP) {
		member = mapped->return_ip;
	}
	/*
	 * A bridge path with MUP_FLAG_BRIDGE_VIA builds the direct reply from
	 * the bridge address and applies the member to the wrapper instead.
	 */
	if ((flags & MUP_FLAG_BRIDGE_VIA) && member) {
		via_member = member;
		member = 0;
	}

	if (transport == MUP_TRANSPORT_UDP) {
		source_ip = member ? member : mapped->server_ip;
		if (partial)
			result = mup_rewrite_udp_partial(packet, source_ip,
							 advertised_ip,
							 source_port,
							 listen_port,
							 peer_token);
		else
			result = mup_rewrite_udp(packet, source_ip,
						 advertised_ip, source_port,
						 listen_port);
	} else if (transport == MUP_TRANSPORT_ICMP) {
		if (member) {
			source_ip = advertised_ip;
			destination_ip = member;
			type = MUP_ICMP_ECHO_REQUEST;
		} else {
			source_ip = mapped->server_ip;
			destination_ip = advertised_ip;
			type = MUP_ICMP_ECHO_REPLY;
		}
		if (partial) {
			result = mup_rewrite_icmp_partial(packet, source_ip,
							  destination_ip, type,
							  server_port,
							  peer_token);
			/*
			 * The token is at most MUP_MAX_PEER_TOKEN and fills
			 * payload bytes 2 and 3, so it is exactly one
			 * big-endian word of the sum.
			 */
			if (!result)
				mup_finish_rewrite(packet, payload_sum + peer_token);
		} else {
			__u32 sequence = peer_token;

			if (mup_src_has(mapped->src_first, mapped->src_last))
				sequence = MUP_ICMP_SEQUENCE(
					((meta >> 16) & 7) + 1, peer_token);
			result = mup_rewrite_icmp(packet, source_ip,
						  destination_ip, type,
						  source_port,
						  (__u16)sequence);
		}
	} else {
		reason = MUP_DROP_TRANSPORT;
		goto fail;
	}
	if (result) {
		/* A packet that failed half way cannot go on. */
		if (clone) {
			count_reason(MUP_DROP_CHECKSUM);
			return MUP_BURST_FAILED;
		}
		return count_and_drop(skb, MUP_DROP_CHECKSUM);
	}
	/*
	 * A path through a bridge wraps the reply for the bridge. The wrapper
	 * of a plain bridge path leaves from the local address. A UDP bridge
	 * via path forges the wrapper from the member. An ICMP bridge via path
	 * reflects it: the wrapper is an Echo Request from the bridge address
	 * to the member, and the Echo Reply of the member reaches the bridge.
	 * A copy of a burst loses the wrapper again after the clone, so the
	 * next path gets the reply as it was.
	 */
	if (flags & MUP_FLAG_BRIDGE) {
		__be32 wrap_source = mapped->local_ip;
		__be32 wrap_destination = mapped->server_ip;
		__u32 echo = via_member && transport == MUP_TRANSPORT_ICMP;

		if (echo) {
			wrap_source = mapped->server_ip;
			wrap_destination = via_member;
		} else if (via_member) {
			wrap_source = via_member;
		}
		reason = mup_bridge_wrap(skb, wrap_source, wrap_destination,
					 ((__u32)source_port << 16) | server_port,
					 ifindex);
		if (reason == MUP_DROP_BRIDGE_SIZE)
			goto fail;
		if (reason == MUP_DROP_NONE && echo)
			reason = mup_bridge_echo(skb);
		*packet = (struct mup_packet){};
		if (reason != MUP_DROP_NONE ||
		    parse_ipv4_l4(skb, packet) != MUP_DROP_NONE) {
			if (clone) {
				count_reason(MUP_DROP_BRIDGE_PACKET);
				return MUP_BURST_FAILED;
			}
			return count_and_drop(skb, MUP_DROP_BRIDGE_PACKET);
		}
	}
	/*
	 * The rewrite and the wrap succeeded, so the copy counts on its egress
	 * path, with the outer length of a bridge path. A copy that the FIB or
	 * the neighbor then refuses counts too, so the measurement shows it as
	 * loss of the path.
	 */
	mup_count_server_path(advertised_ip, instance_nonce, (meta >> 16) & 7,
			      MUP_PATH_COUNTER_EGRESS, mup_packet_length(packet));

	if (clone) {
		int sent = MUP_BURST_SENT;

		result = prepare_clone_l2(skb, packet, ifindex);
		if (result != MUP_DROP_NONE) {
			count_reason(result);
			sent = MUP_BURST_SKIPPED;
		} else if (bpf_clone_redirect(skb, ifindex, 0)) {
			count_reason(MUP_DROP_NEIGHBOR);
			sent = MUP_BURST_SKIPPED;
		}
		if ((flags & MUP_FLAG_BRIDGE) &&
		    mup_bridge_unwrap(skb) != MUP_DROP_NONE) {
			count_reason(MUP_DROP_BRIDGE_PACKET);
			return MUP_BURST_FAILED;
		}
		return sent;
	}
	if ((meta & MUP_DOWN_META_EGRESS) && ifindex == skb->ifindex &&
	    prepare_clone_l2(skb, packet, ifindex) == MUP_DROP_NONE)
		return TC_ACT_OK;
	return redirect_packet(ifindex);

fail:
	if (clone) {
		count_reason(reason);
		return MUP_BURST_SKIPPED;
	}
	return count_and_drop(skb, reason);
}

/*
 * mup_down_send is down_send_core in a function of its own, for the egress
 * program. The verifier checks it once, so the burst loop stays cheap. The
 * ingress program has a larger stack, so it runs the core inline.
 */
__attribute__((noinline)) int mup_down_send(struct __sk_buff *skb,
					    __u32 advertised_ip,
					    __u64 instance_nonce, __u64 meta,
					    __u32 payload_sum)
{
	struct mup_packet packet = {};

	return down_send_core(skb, &packet, advertised_ip, instance_nonce,
			      meta, payload_sum);
}

/*
 * send_down_reply picks the down paths of a reply with the downstream mode of
 * the client, among its healthy down paths. Fallback takes the lowest down
 * path ID, balancer hashes the token as the client upstream does, and burst
 * sends a copy on each healthy down path. A group with a bandwidth limit on a
 * usable path, a preferred path, or weights lets mup_down_plan pick. The packet itself goes on the
 * highest path that it uses. With inline_send, the sends run inline and reuse
 * packet. Otherwise they call mup_down_send.
 */
static __always_inline int send_down_reply(
	struct __sk_buff *skb,
	struct mup_packet *packet,
	const struct server_reverse_value_v1 *reverse,
	const struct down_group_v1 *down,
	__u16 listen_port,
	int partial,
	int at_egress,
	int inline_send)
{
	__u32 usable = (__u32)down->path_mask & (__u32)down->healthy_mask;
	__u32 peer_token = reverse->route_key.peer_token;
	__u32 advertised_ip = reverse->route_key.client.advertised_ip;
	__u64 instance_nonce = reverse->route_key.client.instance_nonce;
	__u64 meta = listen_port;
	struct send_scratch_layout *scratch;
	__u32 scratch_key = 0;
	__u64 members;
	__u32 sending = 0;
	__u32 count = 0;
	__u32 ordinal;
	__u32 hash;
	__u32 final = 0;
	int payload_sum = 0;
	int result;

	if (partial)
		meta |= MUP_DOWN_META_PARTIAL;
	if (at_egress)
		meta |= MUP_DOWN_META_EGRESS;
	meta |= (__u64)(peer_token & MUP_MAX_PEER_TOKEN) << MUP_DOWN_META_TOKEN_SHIFT;
	if (!usable)
		return count_and_drop(skb, MUP_DROP_NO_PATH);

	/*
	 * mup_down_plan writes the member codes into send_scratch, and this
	 * function reads them back on both branches. So the verifier sees the
	 * same kind of value on both, and checks the sends once.
	 */
	scratch = bpf_map_lookup_elem(&send_scratch, &scratch_key);
	if (!scratch)
		return count_and_drop(skb, MUP_DROP_MAP_INVARIANT);
	scratch->plan_members = 0;
	/*
	 * A group without a limit on a usable path, without a preferred path,
	 * and without weights tests these fields and no more.
	 */
	if (down->flags | (down->limit_mask & usable)) {
		int plan;

		/*
		 * The plan takes its inputs from scratch and no arguments,
		 * so it keeps nothing on its stack over its helper calls.
		 */
		scratch->plan_ip = advertised_ip;
		scratch->plan_nonce = instance_nonce;
		scratch->plan_listen = listen_port;
		scratch->plan_token = peer_token;
		scratch->plan_bytes = mup_packet_length(packet);
		plan = mup_down_plan();

		if (plan < 0)
			return count_and_drop(skb, (__u32)-plan);
		sending = plan & 0xff;
	} else if (down->mode == MUP_MODE_BURST) {
		sending = usable;
	} else if (down->mode == MUP_MODE_BALANCER) {
#pragma clang loop unroll(full)
		for (int index = 0; index < 8; index++) {
			if (mup_mask_has(usable, index))
				count++;
		}
		hash = peer_token * 0x9e3779b1U ^ usable * 0x85ebca6bU;
		hash ^= hash >> 16;
		ordinal = hash % count;
		count = 0;
#pragma clang loop unroll(full)
		for (int index = 0; index < 8; index++) {
			if (!mup_mask_has(usable, index))
				continue;
			if (count == ordinal)
				sending = 1U << index;
			count++;
		}
	} else {
		sending = usable & -usable;
	}
	if (!sending)
		return count_and_drop(skb, MUP_DROP_NO_PATH);
	scratch = bpf_map_lookup_elem(&send_scratch, &scratch_key);
	if (!scratch)
		return count_and_drop(skb, MUP_DROP_MAP_INVARIANT);
	members = scratch->plan_members;
	/*
	 * Each copy has the same payload, so one sum serves them all. The sum
	 * is taken before the token is written, and down_send_core adds it.
	 */
	if (partial && (sending & down->icmp_mask)) {
		payload_sum = mup_payload_sum_of(skb, packet->payload_length);
		if (payload_sum < 0)
			return count_and_drop(skb, MUP_DROP_CHECKSUM);
	}
#pragma clang loop unroll(full)
	for (int index = 0; index < 8; index++) {
		if (mup_mask_has(sending, index))
			final = index;
	}
	/* A bounded loop keeps one copy of an inline send in the program. */
#pragma clang loop unroll(disable)
	for (__u32 index = 0; index < 8; index++) {
		__u64 clone_meta = meta | MUP_DOWN_META_CLONE | ((__u64)index << 16) |
				   (((members >> (index * 8)) & 0x1f)
				    << MUP_DOWN_META_MEMBER_SHIFT);

		if (!((sending >> index) & 1) || index == final)
			continue;
		if (inline_send)
			result = down_send_core(skb, packet, advertised_ip,
						instance_nonce, clone_meta,
						payload_sum);
		else
			result = mup_down_send(skb, advertised_ip,
					       instance_nonce, clone_meta,
					       payload_sum);
		if (result == MUP_BURST_FAILED)
			return TC_ACT_SHOT;
	}
	meta |= (__u64)(final & 7) << 16;
	meta |= ((members >> ((final & 7) * 8)) & 0x1f) << MUP_DOWN_META_MEMBER_SHIFT;
	if (inline_send)
		return down_send_core(skb, packet, advertised_ip,
				      instance_nonce, meta, payload_sum);
	return mup_down_send(skb, advertised_ip, instance_nonce, meta,
			     payload_sum);
}

/*
 * server_target_reply sends one reply of the target back to the client on the
 * return path of its route. A partial packet still has CHECKSUM_PARTIAL, so the
 * rewrite leaves the checksum to the device. At egress, a reply that leaves on
 * the same interface gets its Ethernet header from a FIB lookup and goes on,
 * so it does not pass the egress programs of the interface a second time.
 */
static __always_inline int server_target_reply(
	struct __sk_buff *skb,
	struct mup_packet *packet,
	struct server_reverse_value_v1 *reverse,
	int partial,
	int at_egress)
{
	struct registration_value_v1 *registration;
	struct server_route_value_v1 *forward;
	struct down_group_key_v1 down_key = {};
	struct down_group_v1 *down;
	__u16 listen_port = reverse->route_value.listen_port;
	__u32 peer_token = 0;
	__be32 pool_addr = 0;
	__u16 source_port;
	__u64 now;
	int result;

	result = validate_wg(packet, 0, &peer_token);
	if (result != MUP_DROP_NONE)
		return count_and_drop(skb, result);
	now = bpf_ktime_get_ns();
	registration = bpf_map_lookup_elem(&registration_by_key,
					   &reverse->route_key.client);
	if (!registration || registration->expires_at_ns < now)
		return count_and_drop(skb, MUP_DROP_NOT_REGISTERED);
	reverse->route_value.last_seen_ns = now;
	forward = bpf_map_lookup_elem(&server_route_by_key, &reverse->route_key);
	if (!forward || forward->target_port != packet->destination_port)
		return count_and_drop(skb, MUP_DROP_MAP_INVARIANT);
	forward->last_seen_ns = now;
	if (!partial && complete_udp_checksum(skb, packet))
		return count_and_drop(skb, MUP_DROP_CHECKSUM);
	if (!partial &&
	    mup_set_peer_token(packet, reverse->route_key.peer_token))
		return count_and_drop(skb, MUP_DROP_MAP_INVARIANT);
	/*
	 * A group with separate down paths lets the server pick the down path
	 * of each reply. The route knows the listen port of its group, so each
	 * group of a client gets its own down group. Other groups get the reply
	 * on the path of the latest upstream packet.
	 */
	down_key.client = reverse->route_key.client;
	down_key.listen_port = listen_port;
	down = bpf_map_lookup_elem(&server_down_groups, &down_key);
	if (down && down->path_mask)
		return send_down_reply(skb, packet, reverse, down, listen_port,
				       partial, at_egress, !at_egress);
	/*
	 * An ingress reflect path carries no reply reflection. Without a down
	 * group the server has no path to the client. A direct reply from the
	 * server address would be dropped by the client, and it would show a
	 * direct flow from the server to the client.
	 */
	if (reverse->route_value.flags & MUP_FLAG_UP_REFLECT)
		return count_and_drop(skb, MUP_DROP_NO_PATH);
	if (reverse->route_value.flags & MUP_FLAG_RETURN_POOL) {
		pool_addr = pick_reflector(
			reverse->route_value.return_ip,
			reverse->route_value.transport |
				((__u32)reverse->route_value.flags << 8),
			reverse->route_key.peer_token,
			reverse->route_key.client.advertised_ip,
			reverse->route_key.client.instance_nonce);
		if (!pool_addr)
			return count_and_drop(skb, MUP_DROP_NO_PATH);
	}
	/*
	 * A route of a path with a source range sends each reply from a random
	 * value of the range, and an ICMP reply has the tag of the path of the
	 * route. A partial ICMP reply keeps the server port and no tag, because
	 * a device that completes its checksum overwrites the sequence.
	 */
	source_port = reverse->route_value.server_port;
	if (mup_src_has(reverse->route_value.src_first,
			reverse->route_value.src_last))
		source_port = mup_src_random(reverse->route_value.src_first,
					     reverse->route_value.src_last);
	if (reverse->route_value.transport == MUP_TRANSPORT_UDP) {
		__be32 source_ip =
			(reverse->route_value.flags & MUP_FLAG_RETURN_POOL) ?
			pool_addr :
			(reverse->route_value.flags & MUP_FLAG_RETURN_IP) ?
			reverse->route_value.return_ip :
			reverse->route_value.server_local_ip;
		if (partial)
			result = mup_rewrite_udp_partial(
				packet, source_ip,
				reverse->route_key.client.advertised_ip,
				source_port, listen_port,
				reverse->route_key.peer_token);
		else
			result = mup_rewrite_udp(
				packet, source_ip,
				reverse->route_key.client.advertised_ip,
				source_port, listen_port);
		if (result)
			return count_and_drop(skb, MUP_DROP_CHECKSUM);
	} else if (reverse->route_value.transport == MUP_TRANSPORT_ICMP) {
		__be32 source_ip;
		__be32 destination_ip;
		__u8 type;

		if (reverse->route_value.flags &
		    (MUP_FLAG_RETURN_IP | MUP_FLAG_RETURN_POOL)) {
			source_ip = reverse->route_key.client.advertised_ip;
			destination_ip =
				(reverse->route_value.flags & MUP_FLAG_RETURN_POOL) ?
				pool_addr : reverse->route_value.return_ip;
			type = MUP_ICMP_ECHO_REQUEST;
		} else {
			source_ip = reverse->route_value.server_local_ip;
			destination_ip = reverse->route_key.client.advertised_ip;
			type = MUP_ICMP_ECHO_REPLY;
		}
		if (partial)
			result = rewrite_icmp_partial(
				skb, packet, source_ip, destination_ip, type,
				reverse->route_value.server_port,
				reverse->route_key.peer_token);
		else
			result = mup_rewrite_icmp(
				packet, source_ip, destination_ip, type,
				source_port,
				mup_src_has(reverse->route_value.src_first,
					    reverse->route_value.src_last) ?
				MUP_ICMP_SEQUENCE(
					(reverse->route_value.path_id & 7) + 1,
					reverse->route_key.peer_token) :
				(__u16)reverse->route_key.peer_token);
		if (result)
			return count_and_drop(skb, MUP_DROP_CHECKSUM);
	} else {
		return count_and_drop(skb, MUP_DROP_TRANSPORT);
	}
	if (at_egress && reverse->route_value.ifindex == skb->ifindex &&
	    prepare_clone_l2(skb, packet, skb->ifindex) == MUP_DROP_NONE)
		return TC_ACT_OK;
	return redirect_packet(reverse->route_value.ifindex);
}

SEC("tc")
int mup_server_ingress(struct __sk_buff *skb)
{
	struct mup_packet packet = {};
	struct server_config_v1 *configuration;
	struct server_ports_v1 *ports;
	struct registered_path_key_v1 path_key = {};
	struct registered_path_value_v1 *path;
	struct registration_value_v1 *registration;
	struct server_reverse_value_v1 *reverse;
	struct server_route_key_v1 route_key = {};
	struct server_route_value_v1 observed = {};
	struct target_ingress_v1 *inject;
	__u32 configuration_key = 0;
	__u32 peer_token = 0;
	__u16 target_port = 0;
	__u16 reserved_port = 0;
	__u32 in_ports;
	__u32 tag;
	__u64 now;
	int result;

	result = parse_ipv4_l4(skb, &packet);
	if (result != MUP_DROP_NONE)
		return MUP_TCX_NEXT;
	configuration = bpf_map_lookup_elem(&server_config, &configuration_key);
	if (!configuration)
		return MUP_TCX_NEXT;

	inject = bpf_map_lookup_elem(&target_ingress, &configuration_key);
	if (inject && !inject->ifindex)
		inject = 0;
	/*
	 * With ingress delivery, the replies of the target leave through the
	 * egress hook, where mup_server_egress catches them.
	 */
	if (!inject && packet.transport == MUP_TRANSPORT_UDP &&
	    packet.ipv4->source == configuration->target_ip &&
	    packet.ipv4->destination == configuration->source_ip &&
	    packet.source_port == configuration->target_port) {
		/*
		 * The target can also answer other programs on this host, for
		 * example a target on 127.0.0.1. A port without a route is not a
		 * mup port, so the packet goes to the next program.
		 */
		reverse = bpf_map_lookup_elem(&server_route_by_port,
					      &packet.destination_port);
		if (!reverse)
			return MUP_TCX_NEXT;
		/*
		 * A target on this host answers from a local socket, so its
		 * packets have CHECKSUM_PARTIAL, and the device completes the
		 * checksum. The partial rewrites leave the checksum to it.
		 */
		return server_target_reply(
			skb, &packet, reverse,
			configuration->target_ip == configuration->source_ip, 0);
	}

	ports = bpf_map_lookup_elem(&server_ports, &configuration_key);
	if (ports && ports->last >= ports->first)
		in_ports = packet.server_port >= ports->first &&
			   packet.server_port <= ports->last;
	else
		in_ports = packet.server_port == configuration->server_port;
	/*
	 * An Echo packet of a path with a source range has a path tag, and its
	 * identifier is a random value of the range, which need not lie in the
	 * server ports. Only an untagged packet needs a server port here.
	 */
	tag = mup_icmp_tag(&packet);
	if (!in_ports && !tag)
		return MUP_TCX_NEXT;
	if (is_mup_control(&packet))
		return MUP_TCX_NEXT;
	if (packet.transport == MUP_TRANSPORT_ICMP) {
		struct mup_icmphdr *icmp = packet.l4;
		if ((icmp->type != MUP_ICMP_ECHO_REQUEST &&
		     icmp->type != MUP_ICMP_ECHO_REPLY) || icmp->code != 0)
			return MUP_TCX_NEXT;
	}
	path_key.source_ip = packet.ipv4->source;
	path_key.local_ip = packet.ipv4->destination;
	path_key.transport = packet.transport;
	path = 0;
	/*
	 * A tagged packet looks up the tagged key of its path, and it is data
	 * of that path only when the range of the path holds its identifier.
	 * Otherwise, and for an untagged packet, the exact key of a packet on a
	 * server port decides, as for a path without a range.
	 */
	if (tag) {
		path_key.tag = tag;
		path = bpf_map_lookup_elem(&registered_paths, &path_key);
		if (path && !mup_src_contains(path->src_first, path->src_last,
					      packet.server_port))
			path = 0;
		/*
		 * The identifier of a tagged packet is random, so the route
		 * keeps the server port of the path. Each packet would move
		 * the route otherwise.
		 */
		if (path)
			observed.server_port = path->server_port;
	}
	if (!path && in_ports) {
		path_key.server_port = packet.server_port;
		path_key.tag = 0;
		observed.server_port = packet.server_port;
		path = bpf_map_lookup_elem(&registered_paths, &path_key);
	}
	/*
	 * A UDP server port is only a port number, so other traffic of the host
	 * can use it too. For example, a NAT that masquerades a flow to a pod
	 * can pick a port of the server range, and the replies of the pod then
	 * come here before conntrack restores their address. A UDP packet
	 * without a registered path thus goes on unchanged.
	 */
	if (!path && packet.transport == MUP_TRANSPORT_UDP)
		return MUP_TCX_NEXT;
	result = validate_wg(&packet, 1, &peer_token);
	if (result != MUP_DROP_NONE) {
		if (packet.transport == MUP_TRANSPORT_ICMP)
			return MUP_TCX_NEXT;
		return count_and_drop(skb, result);
	}
	/*
	 * An Echo Request with a WireGuard message is not a normal ping. Without
	 * a registered path, for example before the ACK of a new client, the
	 * kernel would echo the message back, and the client would take the
	 * reply as a downstream packet. This holds for a tagged packet outside
	 * the server ports too.
	 */
	if (!path)
		return count_and_drop(skb, MUP_DROP_NOT_REGISTERED);
	/*
	 * A reflected upstream arrives as an Echo Reply from the via host, and
	 * its registered path has MUP_FLAG_UP_REFLECT. Another Echo Reply with a
	 * WireGuard payload is not a reflected upstream, so it goes on to the
	 * kernel.
	 */
	if (packet.transport == MUP_TRANSPORT_ICMP) {
		struct mup_icmphdr *icmp = packet.l4;
		if (icmp->type == MUP_ICMP_ECHO_REPLY &&
		    !(path->flags & MUP_FLAG_UP_REFLECT))
			return MUP_TCX_NEXT;
	}
	/*
	 * The packet is data of the registered path, so it counts on that path
	 * before any later drop. A tagged key and each member of an ingress
	 * reflect pool have their own entry, with the path ID of the path, so
	 * they all count on the one path. The path ID is a plain number, like
	 * the listen port.
	 */
	mup_count_server_path(path->client.advertised_ip,
			      path->client.instance_nonce, path->path_id,
			      MUP_PATH_COUNTER_INGRESS, mup_packet_length(&packet));

	now = bpf_ktime_get_ns();
	if (path->expires_at_ns < now)
		return count_and_drop(skb, MUP_DROP_NOT_REGISTERED);

	registration = bpf_map_lookup_elem(&registration_by_key, &path->client);
	if (!registration || registration->expires_at_ns < now)
		return count_and_drop(skb, MUP_DROP_NOT_REGISTERED);

	route_key.client = path->client;
	route_key.peer_token = peer_token;
	result = check_and_record_duplicate(&route_key, &packet, now);
	if (result != MUP_DROP_NONE)
		return count_and_drop(skb, result);
	observed.transport = packet.transport;
	observed.flags = path->flags;
	observed.path_id = path->path_id;
	observed.client_source_ip = packet.ipv4->source;
	observed.server_local_ip = packet.ipv4->destination;
	observed.return_ip = path->return_ip;
	observed.ifindex = skb->ifindex;
	observed.listen_port = path->listen_port;
	observed.src_first = path->src_first;
	observed.src_last = path->src_last;
	if (configuration->target_ip == configuration->source_ip)
		reserved_port = configuration->target_port;
	result = get_or_create_server_route(&route_key, &observed, reserved_port,
					    &target_port);
	if (result != MUP_DROP_NONE)
		return count_and_drop(skb, result);
	/*
	 * With ingress delivery, the packet comes from the advertised IP of the
	 * client, so the target answers it there, and the answer leaves through
	 * the egress hook of the target interface.
	 */
	if (complete_udp_checksum(skb, &packet) ||
	    mup_clear_peer_token(&packet) ||
	    mup_rewrite_udp(&packet,
			    inject ? route_key.client.advertised_ip :
				     configuration->source_ip,
			    configuration->target_ip, target_port,
			    configuration->target_port))
		return count_and_drop(skb, MUP_DROP_CHECKSUM);
	if (inject) {
#pragma clang loop unroll(full)
		for (int index = 0; index < 6; index++)
			packet.ethernet->destination[index] = inject->mac[index];
		return bpf_redirect(inject->ifindex, BPF_F_INGRESS);
	}

	return redirect_packet(configuration->ifindex);
}

/*
 * mup_server_egress catches the replies of a target with ingress delivery.
 * The target answers the advertised IP of the client at the target port of the
 * route. An earlier egress program can rewrite the reply source to the target
 * address, as a WireGuard router does, so this program must run after it. Every
 * packet of the interface passes here, so a cheap header check comes first,
 * and every other packet goes on unchanged.
 */
SEC("tc")
int mup_server_egress(struct __sk_buff *skb)
{
	void *data = (void *)(long)skb->data;
	void *data_end = (void *)(long)skb->data_end;
	struct ethhdr *ethernet = data;
	struct mup_iphdr *ipv4 = (void *)(ethernet + 1);
	struct mup_udphdr *udp = (void *)(ipv4 + 1);
	struct mup_packet packet = {};
	struct server_config_v1 *configuration;
	struct target_ingress_v1 *inject;
	struct server_reverse_value_v1 *reverse;
	__u32 configuration_key = 0;

	if ((void *)(udp + 1) > data_end)
		return MUP_TCX_NEXT;
	if (mup_read_be16((const __u8 *)&ethernet->protocol) != MUP_ETH_P_IPV4 ||
	    ipv4->version_ihl != 0x45 || ipv4->protocol != MUP_IPPROTO_UDP)
		return MUP_TCX_NEXT;
	configuration = bpf_map_lookup_elem(&server_config, &configuration_key);
	if (!configuration || ipv4->source != configuration->target_ip ||
	    mup_read_be16((const __u8 *)&udp->source) !=
		    configuration->target_port)
		return MUP_TCX_NEXT;
	inject = bpf_map_lookup_elem(&target_ingress, &configuration_key);
	if (!inject || !inject->ifindex || inject->ifindex != skb->ifindex)
		return MUP_TCX_NEXT;
	if (parse_ipv4_l4(skb, &packet) != MUP_DROP_NONE ||
	    packet.transport != MUP_TRANSPORT_UDP)
		return MUP_TCX_NEXT;
	reverse = bpf_map_lookup_elem(&server_route_by_port,
				      &packet.destination_port);
	if (!reverse ||
	    packet.ipv4->destination != reverse->route_key.client.advertised_ip)
		return MUP_TCX_NEXT;
	return server_target_reply(skb, &packet, reverse,
				   mup_udp_is_partial(&packet), 1);
}

static __always_inline void bridge_count(__u32 key, __u32 bytes)
{
	__u64 *counter;

	counter = bpf_map_lookup_elem(&bridge_counters, &key);
	if (counter)
		*counter += 1;
	key++;
	counter = bpf_map_lookup_elem(&bridge_counters, &key);
	if (counter)
		*counter += bytes;
}

/*
 * bridge_is_mup reports a MUP packet: a control frame, or a WireGuard message
 * with a peer token, in UDP or in an ICMP Echo.
 */
static __always_inline int bridge_is_mup(const struct mup_packet *packet)
{
	__u32 peer_token = 0;

	if (packet->transport == MUP_TRANSPORT_ICMP) {
		struct mup_icmphdr *icmp = packet->l4;

		if ((icmp->type != MUP_ICMP_ECHO_REQUEST &&
		     icmp->type != MUP_ICMP_ECHO_REPLY) ||
		    icmp->code != 0)
			return 0;
	}
	return is_mup_control(packet) ||
	       validate_wg(packet, 1, &peer_token) == MUP_DROP_NONE;
}

/*
 * bridge_is_wrapped reports a bridge wrapper: a UDP payload, or the payload of
 * an ICMP Echo Reply, that starts with the bridge magic. A reflector answers
 * the Echo Request of an ICMP bridge via path with that Echo Reply. An Echo
 * Request with the magic is not a wrapper.
 */
static __always_inline int bridge_is_wrapped(const struct mup_packet *packet)
{
	if (packet->transport == MUP_TRANSPORT_ICMP) {
		const struct mup_icmphdr *icmp = packet->l4;

		if (icmp->type != MUP_ICMP_ECHO_REPLY || icmp->code != 0)
			return 0;
	} else if (packet->transport != MUP_TRANSPORT_UDP) {
		return 0;
	}
	return mup_payload_fits(packet, MUP_BRIDGE_HEADER_LEN + 8) &&
	       packet->payload[0] == MUP_BRIDGE_MAGIC_0 &&
	       packet->payload[1] == MUP_BRIDGE_MAGIC_1;
}

/*
 * bridge_send redirects a packet to the interface of the route to its
 * destination. The lookup is the lookup of a forwarded packet, so the bridge
 * host needs IPv4 forwarding.
 */
static __always_inline int bridge_send(struct __sk_buff *skb,
				       const struct mup_packet *packet)
{
	struct bpf_fib_lookup fib = {};
	long result;

	fib.family = AF_INET;
	fib.l4_protocol = packet->ipv4->protocol;
	fib.tot_len = mup_read_be16((const __u8 *)&packet->ipv4->total_length);
	fib.ifindex = skb->ifindex;
	fib.tos = packet->ipv4->tos;
	fib.ipv4_src = packet->ipv4->source;
	fib.ipv4_dst = packet->ipv4->destination;
	result = bpf_fib_lookup(skb, &fib, sizeof(fib), 0);
	if (result != BPF_FIB_LKUP_RET_SUCCESS &&
	    result != BPF_FIB_LKUP_RET_NO_NEIGH)
		return count_and_drop(skb, MUP_DROP_FIB);
	return redirect_packet(fib.ifindex);
}

/*
 * mup_bridge_ingress runs on a MUP bridge. A MUP packet from a client to a
 * port of the bridge goes on to the server of the bridge, from the same
 * source. A wrapped reply from the server or an allowed sender loses its
 * wrapper and goes on to its inner destination, with its inner source. The
 * wrapper is UDP, or an ICMP Echo Reply that a reflector sends. For ICMP the
 * identifier is the port that picks the entry. Every
 * other packet goes on to the kernel, so a normal ping still gets its reply.
 * The bridge has up to MUP_MAX_BRIDGES entries, and the port of a packet
 * picks the entry with its server and its allowed senders.
 */
SEC("tc")
int mup_bridge_ingress(struct __sk_buff *skb)
{
	struct mup_packet packet = {};
	struct bridge_config_v1 *configuration;
	struct bridge_allow_key_v1 sender = {};
	__u32 bridge = 0;
	__be32 server_ip = 0;
	__u8 inner_protocol;
	int result;

	result = parse_ipv4_l4(skb, &packet);
	if (result != MUP_DROP_NONE)
		return MUP_TCX_NEXT;
	/*
	 * The address check comes before the entry search. A packet to another
	 * host then leaves after one lookup, and only a packet to the bridge
	 * host pays for the search of the entries.
	 */
	if (!bpf_map_lookup_elem(&bridge_addresses, &packet.ipv4->destination))
		return MUP_TCX_NEXT;
	/*
	 * The first used entry whose port range holds the port of the packet
	 * takes the packet. Go keeps the port ranges of the entries apart, so
	 * at most one entry matches. The loop copies the server of the entry,
	 * because a map value pointer must not be used after a helper changes
	 * the packet.
	 */
#pragma clang loop unroll(full)
	for (int index = 0; index < MUP_MAX_BRIDGES; index++) {
		__u32 configuration_key = index;

		configuration = bpf_map_lookup_elem(&bridge_config,
						    &configuration_key);
		if (!configuration || !configuration->server_ip ||
		    packet.server_port < configuration->port_first ||
		    packet.server_port > configuration->port_last)
			continue;
		bridge = index;
		server_ip = configuration->server_ip;
		break;
	}
	if (!server_ip)
		return MUP_TCX_NEXT;

	if (bridge_is_wrapped(&packet)) {
		sender.prefixlen = 64;
		sender.bridge = bridge;
		sender.address = packet.ipv4->source;
		if (!bpf_map_lookup_elem(&bridge_allow, &sender))
			return count_and_drop(skb, MUP_DROP_BRIDGE_SOURCE);
		inner_protocol = packet.payload[3];
		if (packet.payload[2] != MUP_BRIDGE_VERSION ||
		    (inner_protocol != MUP_IPPROTO_UDP &&
		     inner_protocol != MUP_IPPROTO_ICMP))
			return count_and_drop(skb, MUP_DROP_BRIDGE_PACKET);
		if (mup_bridge_unwrap(skb) != MUP_DROP_NONE)
			return count_and_drop(skb, MUP_DROP_BRIDGE_PACKET);
		packet = (struct mup_packet){};
		if (parse_ipv4_l4(skb, &packet) != MUP_DROP_NONE ||
		    !bridge_is_mup(&packet))
			return count_and_drop(skb, MUP_DROP_BRIDGE_PACKET);
		/*
		 * The sender leaves the UDP checksum of a packet from a local
		 * socket to its device. A device that finds the UDP header by
		 * the IPv4 header, for example vmxnet3, does not complete a
		 * checksum behind the wrapper, so the inner packet still holds
		 * the pseudo-header sum only, and its receiver would drop it.
		 * The bridge computes the checksum of such a packet.
		 */
		if (mup_udp_is_partial(&packet)) {
			__u8 *check = packet.l4;

			check[6] = 0;
			check[7] = 0;
			if (complete_udp_checksum(skb, &packet))
				return count_and_drop(skb, MUP_DROP_CHECKSUM);
		}
		bridge_count(MUP_BRIDGE_DOWN_PACKETS, skb->len);
		return bridge_send(skb, &packet);
	}

	if (packet.ipv4->source == server_ip || !bridge_is_mup(&packet))
		return MUP_TCX_NEXT;
	if (packet.transport == MUP_TRANSPORT_ICMP) {
		struct mup_icmphdr *icmp = packet.l4;

		if (icmp->type != MUP_ICMP_ECHO_REQUEST)
			return MUP_TCX_NEXT;
		result = mup_rewrite_icmp(&packet, packet.ipv4->source,
					  server_ip, MUP_ICMP_ECHO_REQUEST,
					  packet.server_port,
					  mup_read_be16((const __u8 *)&icmp->sequence));
	} else {
		if (complete_udp_checksum(skb, &packet))
			return count_and_drop(skb, MUP_DROP_CHECKSUM);
		result = mup_rewrite_udp(&packet, packet.ipv4->source, server_ip,
					 packet.source_port,
					 packet.destination_port);
	}
	if (result)
		return count_and_drop(skb, MUP_DROP_CHECKSUM);
	bridge_count(MUP_BRIDGE_UP_PACKETS, skb->len);
	return bridge_send(skb, &packet);
}

SEC("tc")
int mup_test_parse(struct __sk_buff *skb)
{
	struct mup_packet packet = {};
	return parse_ipv4_l4(skb, &packet);
}

SEC("tc")
int mup_test_validate_local(struct __sk_buff *skb)
{
	struct mup_packet packet = {};
	__u32 peer_token = 0;
	int result = parse_ipv4_l4(skb, &packet);

	if (result != MUP_DROP_NONE)
		return result;
	return validate_wg(&packet, 0, &peer_token);
}

SEC("tc")
int mup_test_validate_tunneled(struct __sk_buff *skb)
{
	struct mup_packet packet = {};
	__u32 peer_token = 0;
	int result = parse_ipv4_l4(skb, &packet);

	if (result != MUP_DROP_NONE)
		return result;
	return validate_wg(&packet, 1, &peer_token);
}

SEC("tc")
int mup_test_control(struct __sk_buff *skb)
{
	struct mup_packet packet = {};
	int result = parse_ipv4_l4(skb, &packet);

	if (result != MUP_DROP_NONE)
		return 0;
	return is_mup_control(&packet);
}
