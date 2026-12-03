#pragma once

#define MUP_ABI_VERSION 1
#define MUP_CONTROL_MAGIC 0x4d555043U
#define MUP_CONTROL_FRAME_LEN 48
#define MUP_MAX_PEER_TOKEN 4095U
#define MUP_MAX_ROUTES_PER_SOURCE 1024U
#define MUP_TCX_NEXT (-1)
#define MUP_FLAG_RETURN_IP (1U << 0)
/*
 * A route with MUP_FLAG_RETURN_POOL returns through a pool of addresses. The
 * return_ip field holds the pool base, and the prefix field holds the prefix
 * length. MUP_FLAG_BALANCE_PER_PACKET picks the per-packet balance mode, and a
 * route without it uses the per-peer mode.
 */
#define MUP_FLAG_RETURN_POOL (1U << 1)
#define MUP_FLAG_BALANCE_PER_PACKET (1U << 2)
/*
 * A server down path with MUP_FLAG_BRIDGE goes through a MUP bridge. The
 * server_ip field holds the bridge address, and the server wraps each reply
 * in a UDP packet from local_ip to the bridge.
 */
#define MUP_FLAG_BRIDGE (1U << 4)
/*
 * A client up path with MUP_FLAG_UP_REFLECT reflects the upstream through its
 * return_ip, or through one member of its pool. On an ICMP path the client
 * sends an Echo Request to the member with the server as the source. On a UDP
 * path it sends to the server with the member as the source. A registered path
 * with the flag on the server accepts the reflected upstream from that source,
 * including an ICMP Echo Reply.
 */
#define MUP_FLAG_UP_REFLECT (1U << 5)
/*
 * A server down path with MUP_FLAG_BRIDGE and MUP_FLAG_BRIDGE_VIA applies its
 * return IP or pool to the leg to the bridge. The server wraps the direct
 * reply from the bridge address. On a UDP path the wrapper is a UDP packet
 * from the member to the bridge. On an ICMP path the wrapper is an ICMP Echo
 * Request from the bridge to the member, and the member reflects it to the
 * bridge as an Echo Reply. It must match protocol.ControlFlagBridgeVia.
 */
#define MUP_FLAG_BRIDGE_VIA (1U << 6)
#define MUP_MAX_POOL 16
/*
 * MUP_MAX_BRIDGES is the number of entries of a bridge. It must match
 * dataplane.MaxBridges.
 */
#define MUP_MAX_BRIDGES 8
/*
 * The bridge wrapper is a UDP header and a 12-byte bridge header between the
 * IPv4 header and the transport header of a packet. The bridge header holds
 * the magic "MB", the version, the inner protocol, and the inner source and
 * destination addresses. The wrapper of an ICMP bridge via path has an 8-byte
 * ICMP Echo header in place of the UDP header, with the server port as the
 * identifier, so the overhead is the same.
 */
#define MUP_BRIDGE_MAGIC_0 0x4d
#define MUP_BRIDGE_MAGIC_1 0x42
#define MUP_BRIDGE_VERSION 1
#define MUP_BRIDGE_HEADER_LEN 12
#define MUP_BRIDGE_OVERHEAD 20
/*
 * A group with MUP_GROUP_FLAG_DEDUP gets copies of each downstream packet on
 * several down paths, so the client drops the later copies.
 */
#define MUP_GROUP_FLAG_DEDUP (1U << 0)
/*
 * The Echo sequence of an ICMP data packet holds the peer token in bits 0 to
 * 11 and a path tag in bits 12 to 15. A packet of a path with a source range
 * has the tag of its path slot plus one, 1 to MUP_MAX_PATH_TAG. Every other
 * packet has tag 0, so its sequence is the token alone. A device that
 * completes a partial checksum can write 0xffff into the sequence, so a tag
 * above MUP_MAX_PATH_TAG counts as tag 0.
 */
#define MUP_ICMP_TAG_SHIFT 12
#define MUP_ICMP_TOKEN_MASK 0x0fffU
#define MUP_MAX_PATH_TAG 8U
#define MUP_ICMP_SEQUENCE(tag, token) \
	((((__u32)(tag)) << MUP_ICMP_TAG_SHIFT) | \
	 ((__u32)(token) & MUP_ICMP_TOKEN_MASK))
#define MUP_ICMP_SEQUENCE_TAG(sequence) \
	(((__u32)(sequence) >> MUP_ICMP_TAG_SHIFT) & 0xfU)
#define MUP_ICMP_SEQUENCE_TOKEN(sequence) ((__u32)(sequence) & MUP_ICMP_TOKEN_MASK)
/*
 * A path with a bandwidth limit has MUP_LIMIT_PATH or MUP_LIMIT_MEMBER in its
 * limit field. MUP_LIMIT_PATH gives the path one bucket. MUP_LIMIT_MEMBER
 * gives each member of its pool a bucket of its own, and a path with one via
 * address uses the bucket of member 0. A path without either bit has no limit.
 */
#define MUP_LIMIT_PATH (1U << 0)
#define MUP_LIMIT_MEMBER (1U << 1)
/*
 * client_rate_buckets holds the bucket of each client path slot at the slot,
 * and the bucket of member M of slot S at MUP_RATE_MEMBER_BASE + S *
 * MUP_MAX_POOL + M.
 */
#define MUP_RATE_MEMBER_BASE 8
#define MUP_RATE_BUCKETS (MUP_RATE_MEMBER_BASE + 8 * MUP_MAX_POOL)
/*
 * A down group with MUP_DOWN_GROUP_PREFERRED tries its preferred path first in
 * the failover mode. A balancer group with MUP_DOWN_GROUP_WEIGHTED has paths
 * of different weights. Go sets each flag only for the mode that uses it.
 */
#define MUP_DOWN_GROUP_PREFERRED (1U << 0)
#define MUP_DOWN_GROUP_WEIGHTED (1U << 1)

enum mup_mode {
	MUP_MODE_FALLBACK = 0,
	MUP_MODE_BALANCER = 1,
	MUP_MODE_BURST = 2,
};

enum mup_transport_id {
	MUP_TRANSPORT_UDP = 0,
	MUP_TRANSPORT_ICMP = 1,
};

enum mup_control_type {
	MUP_CONTROL_REGISTER = 1,
	MUP_CONTROL_REGISTER_ACK = 2,
	MUP_CONTROL_PROBE = 3,
	MUP_CONTROL_PROBE_REPLY = 4,
	MUP_CONTROL_DEREGISTER = 5,
	MUP_CONTROL_ERROR = 6,
	MUP_CONTROL_DOWN_REGISTER = 7,
};

enum mup_drop_reason {
	MUP_DROP_NONE = 0,
	MUP_DROP_MALFORMED_IPV4 = 1,
	MUP_DROP_IPV4_OPTIONS = 2,
	MUP_DROP_IPV4_FRAGMENT = 3,
	MUP_DROP_MALFORMED_L4 = 4,
	MUP_DROP_WG_TYPE = 5,
	MUP_DROP_WG_LENGTH = 6,
	MUP_DROP_WG_RESERVED = 7,
	MUP_DROP_NOT_REGISTERED = 8,
	MUP_DROP_PATH_MISMATCH = 9,
	MUP_DROP_TRANSPORT = 10,
	MUP_DROP_PEER_TOKEN_POOL = 11,
	MUP_DROP_TARGET_PORT_POOL = 12,
	MUP_DROP_MAP_INVARIANT = 13,
	MUP_DROP_ROUTE_MISS = 14,
	MUP_DROP_NO_PATH = 15,
	MUP_DROP_DUPLICATE = 16,
	MUP_DROP_FIB = 17,
	MUP_DROP_NEIGHBOR = 18,
	MUP_DROP_TAIL_CALL = 19,
	MUP_DROP_CHECKSUM = 20,
	MUP_DROP_SOURCE_LIMIT = 21,
	MUP_DROP_DOWNSTREAM_SOURCE = 22,
	MUP_DROP_BRIDGE_SOURCE = 23,
	MUP_DROP_BRIDGE_PACKET = 24,
	MUP_DROP_BRIDGE_SIZE = 25,
	MUP_DROP_RATE_LIMIT = 26,
	/*
	 * A handshake initiation on a routed listener whose mac1 matches the
	 * router key of no node of the listener.
	 */
	MUP_DROP_ROUTER_NO_MATCH = 27,
	/*
	 * A packet on a routed listener from an unknown endpoint whose receiver
	 * index names no node.
	 */
	MUP_DROP_ROUTER_UNKNOWN = 28,
	MUP_DROP_REASON_COUNT = 29,
};

struct control_v1 {
	__be32 magic;
	__u8 version;
	__u8 type;
	__u8 transport;
	__u8 flags;
	__be16 length;
	__be16 status;
	__be16 path_id;
	__be16 listen_port;
	__be16 server_port;
	__be16 reserved;
	__be32 advertised_ip;
	__be32 return_ip;
	__be64 instance_nonce;
	__be32 sequence;
	__be32 lease_seconds;
	__be32 reserved_tail;
} __attribute__((packed));

struct client_key_v1 {
	__be32 advertised_ip;
	__u32 padding;
	__be64 instance_nonce;
};

struct server_route_key_v1 {
	struct client_key_v1 client;
	__be32 peer_token;
	__u32 padding;
};

/*
 * An exact key has the server port of the path and tag 0. The tagged key of
 * an ICMP path with a source range has a server_port of 0 and the path tag,
 * the path slot plus one. The server looks up the tagged key for an Echo
 * packet with a tag, because its identifier is a random value of the range.
 */
struct registered_path_key_v1 {
	__be32 source_ip;
	__be32 local_ip;
	__be16 server_port;
	__u8 transport;
	__u8 tag;
};

struct client_config_v1 {
	__be64 instance_nonce;
	__be32 advertised_ip;
	__u32 generation;
};

/*
 * MUP_MAX_NODES is the number of client nodes, the groups of path_groups. A
 * node ID is 0 to MUP_MAX_NODES - 1, the index of the node in the config.
 */
#define MUP_MAX_NODES 8

/*
 * client_listener_key_v1 names a listen address of the client: a local IPv4
 * address, or 0 for any address, and a port. The port is in host order, like
 * listen_port of peer_endpoint_key_v1.
 */
struct client_listener_key_v1 {
	__be32 local_ip;
	__u16 port;
	__u16 padding;
};

/*
 * client_listener_v1 holds the nodes of one listen address, one bit for each
 * node ID. A listener with routed == 0 has one node, and each peer packet goes
 * to it. A routed listener picks the node of a peer with the router: from the
 * mac1 of a handshake initiation, from the endpoint record, or from the
 * receiver index of router_index_node.
 */
struct client_listener_v1 {
	__u8 node_mask;
	__u8 routed;
	__u16 padding;
};

/*
 * MUP_MAX_ROUTER_KEYS is the number of router key slots, the entries of
 * router_keys. A node can have several keys. It must match MaxRouterKeys in
 * the dataplane and config packages.
 */
#define MUP_MAX_ROUTER_KEYS 32

/*
 * router_key_v1 is one router key slot: the BLAKE2s chaining value after the
 * key block of the keyed BLAKE2s-128 with the mac1 key of a WireGuard server,
 * and the node ID of that server. Go compresses the key block, so the program
 * runs only the two message blocks of an initiation. A slot with valid == 0
 * is unset.
 */
struct router_key_v1 {
	__u32 h[8];
	__u32 valid;
	__u32 node;
};

/*
 * A router bridge sends the peers of its node straight to a WireGuard target,
 * without MUP paths. The client rewrites a peer packet with the token T to
 * source_ip and the port MUP_ROUTER_BRIDGE_PORT_BASE + T, so the ports are
 * 61441 to 65535, above the default Linux ephemeral range.
 */
#define MUP_ROUTER_BRIDGE_PORT_BASE 61440U

/*
 * router_bridge_v1 is the router bridge of one node: the target, the source
 * address toward it, and the interface of the route to it. target_port is in
 * host order, like the other client ports. A bridge with valid == 0 is unset.
 */
struct router_bridge_v1 {
	__be32 target_ip;
	__be32 source_ip;
	__u16 target_port;
	__u16 padding;
	__u32 ifindex;
	__u32 valid;
};

/*
 * router_bridge_key_v1 names the target of a router bridge in
 * router_bridge_by_target. port is in host order.
 */
struct router_bridge_key_v1 {
	__be32 ip;
	__u16 port;
	__u16 padding;
};

/*
 * The peers of one node use only the paths in path_mask. A group with
 * separate down paths also accepts replies from the down paths in down_mask.
 * The return_ip field is not used.
 */
struct path_group_v1 {
	__be32 return_ip;
	__u8 mode;
	__u8 flags;
	__u8 path_mask;
	__u8 down_mask;
};

/*
 * client_down_path_v1 is one down path of a client, by down path ID. The
 * client accepts a reply from server_ip, from return_ip with
 * MUP_FLAG_RETURN_IP, or from the pool of return_ip and prefix with
 * MUP_FLAG_RETURN_POOL. The program writes last_seen_ns for each reply.
 */
struct client_down_path_v1 {
	__be32 server_ip;
	__be32 return_ip;
	__be16 server_port;
	__u8 transport;
	__u8 flags;
	__u8 prefix;
	__u8 padding[3];
	__u64 last_seen_ns;
};

/* The client drops a second copy of a downstream burst packet. */
struct client_duplicate_key_v1 {
	__be32 peer_token;
	__u8 identity[24];
};

/*
 * down_group_key_v1 names the down group of one listen port of a client. All
 * groups of a client share the client key, so the listen port tells them apart.
 */
struct down_group_key_v1 {
	struct client_key_v1 client;
	__be16 listen_port;
	__u8 padding[6];
};

/*
 * down_group_v1 holds the down paths of one group of a client on a server,
 * keyed by the client key and the listen port. The server program picks a
 * down path for each reply of the group with mode, among the paths in
 * path_mask & healthy_mask. The paths in icmp_mask use ICMP. Go writes it from
 * the DOWN_REGISTER frames and the probe replies.
 */
struct down_group_v1 {
	__u8 mode;
	__u8 path_mask;
	__u8 healthy_mask;
	__u8 icmp_mask;
	/*
	 * limit_mask has a bit for each path of the group with a bandwidth
	 * limit. Go keeps it from the limits of the down paths. flags holds the
	 * MUP_DOWN_GROUP_* flags, and preferred is the path that the failover
	 * mode tries first with MUP_DOWN_GROUP_PREFERRED. weights holds the share
	 * of each path in the balancer mode, and Go writes 1 for an equal share.
	 */
	__u8 limit_mask;
	__u8 flags;
	__u8 preferred;
	__u8 padding;
	__u8 weights[8];
};

struct down_path_key_v1 {
	struct client_key_v1 client;
	__u32 path_id;
	__u32 padding;
};

/*
 * path_counter_v1 counts the data packets of one path in one direction. bytes
 * is the sum of their IPv4 total lengths at the count point. The client keeps
 * one counter for each ingress path slot, at index 0 to 7 of
 * client_path_counters, and one for each egress path slot, at index
 * MUP_PATH_COUNTER_EGRESS_BASE plus the slot.
 */
struct path_counter_v1 {
	__u64 packets;
	__u64 bytes;
};

#define MUP_PATH_COUNTER_EGRESS_BASE 8
#define MUP_PATH_COUNTERS 16

enum mup_path_counter_direction {
	MUP_PATH_COUNTER_INGRESS = 0,
	MUP_PATH_COUNTER_EGRESS = 1,
};

/*
 * path_counter_key_v1 names the counter of one path of a client on a server.
 * An ingress counter holds the packets that the server received on the
 * ingress path path_id, and an egress counter the packets that it sent on the
 * egress path path_id. It has the layout of down_path_key_v1, with the
 * direction in the place of its padding, so the server builds both keys in
 * the same scratch value. Go creates and deletes the counters, and the
 * program only adds to a counter that exists.
 */
struct path_counter_key_v1 {
	struct client_key_v1 client;
	__u32 path_id;
	__u32 direction;
};

/*
 * down_path_v1 is one down path of a client on a server. A direct path sends
 * from server_ip. A path with MUP_FLAG_RETURN_IP returns through return_ip. A
 * path with MUP_FLAG_RETURN_POOL returns through the first count members,
 * which are the healthy members of the pool for this client. A path with
 * MUP_FLAG_BRIDGE wraps the reply from local_ip to the bridge at server_ip.
 * With MUP_FLAG_BRIDGE_VIA as well, the UDP wrapper of a UDP path is from the
 * member instead, and the wrapper of an ICMP path is an Echo Request from
 * server_ip to the member, which the member reflects to the bridge.
 */
struct down_path_v1 {
	__be32 server_ip;
	__be32 return_ip;
	__u32 ifindex;
	__be16 server_port;
	__u8 transport;
	__u8 flags;
	__u32 count;
	__be32 local_ip;
	__be32 members[MUP_MAX_POOL];
	/*
	 * The source range of the path in host order, or a src_first of 0 for
	 * none. Each reply then takes a random UDP source port or ICMP
	 * identifier of the range, and an ICMP reply has the tag of the path.
	 */
	__u16 src_first;
	__u16 src_last;
	/*
	 * The MUP_LIMIT_* bits of the bandwidth limit of the path. Its buckets
	 * are in server_rate_buckets.
	 */
	__u8 limit;
	__u8 padding[3];
};

/*
 * rate_bucket_v1 is the bucket of one bandwidth limit, in the virtual
 * scheduling form of GCRA. cost_q16 is the cost of one byte in nanoseconds, in
 * 48.16 fixed point, and burst_ns is the burst that the bucket allows. Go
 * writes both. tat_ns is the theoretical arrival time, which the programs
 * move with a compare-and-swap. A bucket with a cost_q16 of 0 has room for
 * every packet.
 */
struct rate_bucket_v1 {
	__u64 tat_ns;
	__u64 cost_q16;
	__u64 burst_ns;
};

/*
 * rate_bucket_key_v1 names a bucket of one down path of a client on a server:
 * member 0 for a limit of the whole path, or the index of the pool member for
 * a limit per member. It has the layout of down_path_key_v1, so the server
 * builds it in the same scratch value. Go creates and deletes the buckets with
 * the path.
 */
struct rate_bucket_key_v1 {
	struct client_key_v1 client;
	__u32 path_id;
	__u32 member;
};

/*
 * bridge_config_v1 is one entry of a bridge: its server, and the ports and
 * ICMP identifiers that it takes. An entry with a zero server_ip is unused.
 */
struct bridge_config_v1 {
	__be32 server_ip;
	__u16 port_first;
	__u16 port_last;
};

/*
 * bridge_allow_key_v1 is the key of the LPM trie of the bridge senders. The
 * LPM data is the 4 bytes of bridge, the entry index, followed by the 4 bytes
 * of address. A sender prefix of N bits has a prefixlen of 32 + N, and the
 * program looks up a sender with a prefixlen of 64.
 */
struct bridge_allow_key_v1 {
	__u32 prefixlen;
	__u32 bridge;
	__be32 address;
};

enum mup_bridge_counter {
	MUP_BRIDGE_UP_PACKETS = 0,
	MUP_BRIDGE_UP_BYTES = 1,
	MUP_BRIDGE_DOWN_PACKETS = 2,
	MUP_BRIDGE_DOWN_BYTES = 3,
	MUP_BRIDGE_COUNTERS = 4,
};

struct server_config_v1 {
	__be32 target_ip;
	__be32 source_ip;
	__u32 ifindex;
	__be16 target_port;
	__be16 server_port;
};

/*
 * target_ingress_v1 turns on the ingress delivery of a target on the server
 * host, for example a WireGuard router with a TC fast path on that interface.
 * The server injects each upstream packet into the ingress hook of ifindex,
 * from the advertised IP of the client and the target port of the route, with
 * mac as the Ethernet destination. It catches the replies of the target in
 * the egress hook of the same interface. An ifindex of zero turns it off.
 */
struct target_ingress_v1 {
	__u32 ifindex;
	__u8 mac[6];
	__u8 padding[2];
};

/*
 * The server accepts every port from first to last. server_config_v1 keeps
 * the first port, so a server without this entry accepts only that port.
 */
struct server_ports_v1 {
	__u16 first;
	__u16 last;
};

struct registration_value_v1 {
	__be32 return_ip;
	__be16 listen_port;
	__u8 flags;
	__u8 path_count;
	__u64 expires_at_ns;
};

struct registered_path_value_v1 {
	struct client_key_v1 client;
	__u64 expires_at_ns;
	__be16 path_id;
	__u8 flags;
	__u8 prefix;
	__be32 return_ip;
	/* The listen port of the group whose REGISTER frame made the path. */
	__be16 listen_port;
	/*
	 * The source range of the path, or a src_first of 0 for none. A tagged
	 * Echo packet is data of the path only when its identifier is in the
	 * range. server_port is the server port of the path, because a tagged
	 * key does not hold it. All three are in host order, like listen_port,
	 * which Go writes as a plain number although its type says __be16.
	 */
	__u16 src_first;
	__u16 src_last;
	__u16 server_port;
};

struct peer_endpoint_key_v1 {
	__be32 source_ip;
	__be32 local_ip;
	__be16 source_port;
	__be16 listen_port;
};

/*
 * node is the node ID of the endpoint, the key of its group in path_groups.
 * key is the router key slot plus one of the last handshake initiation that
 * the router matched for the endpoint, or 0 when the router matched none.
 */
struct peer_token_value_v1 {
	__be32 peer_token;
	__u8 node;
	__u8 key;
	__u8 padding[2];
	__u64 last_seen_ns;
};

/* node is the node ID of the endpoint, as in its peer_token_value_v1. */
struct peer_endpoint_value_v1 {
	struct peer_endpoint_key_v1 endpoint;
	__u32 ifindex;
	__u64 last_seen_ns;
	__u8 node;
	__u8 padding[7];
};

struct server_route_value_v1 {
	__be16 target_port;
	__be16 server_port;
	__u8 transport;
	__u8 flags;
	__be16 path_id;
	__be32 client_source_ip;
	__be32 server_local_ip;
	__be32 return_ip;
	__u32 ifindex;
	__u64 last_seen_ns;
	/* The listen port of the group of the path that the route follows. */
	__be16 listen_port;
	/*
	 * The source range of the path that the route follows, in host order,
	 * from the registered path. A src_first of 0 means none.
	 */
	__u16 src_first;
	__u16 src_last;
	__u8 padding[2];
};

struct server_reverse_value_v1 {
	struct server_route_key_v1 route_key;
	struct server_route_value_v1 route_value;
};

struct path_config_v1 {
	__be32 destination_ip;
	__be32 source_ip;
	__u32 ifindex;
	__be16 server_port;
	__u8 transport;
	__u8 priority;
	/*
	 * bridge is the address of a bridge that emits the reflected upstream of
	 * an up reflect route. The client egress wraps the reflected packet for
	 * the bridge, because the client cannot send the spoofed packet itself.
	 * It is zero on a route that the client sends itself.
	 */
	__be32 bridge;
	/*
	 * limit holds the MUP_LIMIT_* bits of the bandwidth limit of the path,
	 * with its buckets in client_rate_buckets. weight is the share of the
	 * path in the balancer mode, and Go writes 1 for an equal share.
	 */
	__u8 limit;
	__u8 weight;
	__u8 padding[2];
};

/*
 * The return IP of a client path slot, set when flags has MUP_FLAG_RETURN_IP.
 * With MUP_FLAG_RETURN_POOL the return_ip is a pool base and prefix is its
 * prefix length, so the client accepts any downstream source in the range.
 */
struct path_return_v1 {
	__be32 return_ip;
	__u8 flags;
	__u8 prefix;
	__u8 padding[2];
};

/*
 * path_src_v1 is the source range of one client path, in host order. Each data
 * packet of the path takes a random UDP source port or ICMP identifier from
 * first to last. A first of 0 means no range. client_path_src holds it by path
 * slot, and client_down_src by down path slot.
 */
struct path_src_v1 {
	__u16 first;
	__u16 last;
};

/*
 * up_reflect_v1 holds the reflect members of one client up path, by path slot.
 * The client reflects the upstream of the slot through the first count members,
 * which are the healthy members for the path. A single return IP is a pool of
 * one member. Without MUP_FLAG_BALANCE_PER_PACKET the client hashes the peer
 * token to a member. With it the client keeps the packets of a peer on one
 * member while they come close together, and moves the peer to the next member
 * after a pause (see flowlet_v1). The client egress reads it when the slot has
 * MUP_FLAG_UP_REFLECT.
 */
struct up_reflect_v1 {
	__u32 count;
	__u8 flags;
	__u8 padding[3];
	__be32 members[MUP_MAX_POOL];
};

/*
 * reflector_key_v1 names a return pool by its base and transport. A UDP route
 * and an ICMP route can share a range, and each keeps its own health.
 */
struct reflector_key_v1 {
	__be32 base;
	__u8 transport;
	__u8 padding[3];
};

/*
 * reflector_pool_v1 holds the reflectors of one pool, keyed by reflector_key_v1.
 * The Go prober writes it. count is the number of addresses, healthy_mask has
 * one bit for each healthy address, and addresses holds the pool members. The
 * server program reads it when it reflects a downstream reply.
 */
struct reflector_pool_v1 {
	__u32 count;
	__u64 healthy_mask;
	__be32 addresses[MUP_MAX_POOL];
};

/*
 * MUP_FLOWLET_GAP_NS is the pause that ends a flowlet of a peer. The members of
 * a pool have delays that differ by a few ms, so packets that go through
 * different members can overtake each other. The per-packet balance mode
 * keeps the packets of a peer on one member while they come closer than this
 * gap, and moves the peer to the next member after a longer pause. The
 * packets before the pause have then left the old member.
 */
#define MUP_FLOWLET_GAP_NS (10ULL * 1000 * 1000)

/*
 * flowlet_v1 is the flowlet record of one peer on one pool in the per-packet
 * balance mode. last_ns is the time of the last packet of the peer, and offset
 * counts the pauses longer than MUP_FLOWLET_GAP_NS. A packet starts at member
 * (hash of the peer token + offset) % count, the hash of the per-peer mode, so
 * the first packet of a peer starts on its per-peer member. Then the walk to
 * the next healthy member, or to the next member with room, goes on from
 * there. The programs update the record without a lock. A race between CPUs
 * can move a peer one member more, and does no other harm.
 */
struct flowlet_v1 {
	__u64 last_ns;
	__u32 offset;
	__u32 padding;
};

/*
 * up_flowlet_key_v1 names the flowlet of a peer on the ingress reflect pool of
 * a client path slot, in up_reflect_flowlets.
 */
struct up_flowlet_key_v1 {
	__u32 slot;
	__u32 peer_token;
};

/*
 * reflector_flowlet_key_v1 names the flowlet of a peer of a client on a return
 * pool of the server, in reflector_flowlets. The pool of a route has its base
 * and transport, and a path_id of 0. The pool of a down path has a base and a
 * transport of 0, and the ID of the down path. The bandwidth room check and the
 * member choice of one reply use the same key, so they see the same record.
 */
struct reflector_flowlet_key_v1 {
	struct client_key_v1 client;
	__be32 base;
	__u16 peer_token;
	__u8 transport;
	__u8 path_id;
};

struct path_state_v1 {
	__u32 generation;
	__u32 healthy_mask;
};

struct duplicate_key_v1 {
	struct server_route_key_v1 route;
	__u8 identity[24];
};

struct event_v1 {
	__u64 timestamp_ns;
	__u32 reason;
	__u32 ifindex;
	struct client_key_v1 client;
};

struct event_limit_v1 {
	struct bpf_spin_lock lock;
	__u32 emitted;
	__u64 window_started_ns;
};

_Static_assert(sizeof(struct control_v1) == 48, "control_v1 ABI");
_Static_assert(sizeof(struct client_key_v1) == 16, "client_key_v1 ABI");
_Static_assert(sizeof(struct server_route_key_v1) == 24, "server_route_key_v1 ABI");
_Static_assert(sizeof(struct registered_path_key_v1) == 12, "registered_path_key_v1 ABI");
_Static_assert(sizeof(struct client_config_v1) == 16, "client_config_v1 ABI");
_Static_assert(sizeof(struct path_group_v1) == 8, "path_group_v1 ABI");
_Static_assert(sizeof(struct server_config_v1) == 16, "server_config_v1 ABI");
_Static_assert(sizeof(struct server_ports_v1) == 4, "server_ports_v1 ABI");
_Static_assert(sizeof(struct target_ingress_v1) == 12, "target_ingress_v1 ABI");
_Static_assert(sizeof(struct registration_value_v1) == 16, "registration_value_v1 ABI");
_Static_assert(sizeof(struct registered_path_value_v1) == 40, "registered_path_value_v1 ABI");
_Static_assert(sizeof(struct peer_endpoint_key_v1) == 12, "peer_endpoint_key_v1 ABI");
_Static_assert(sizeof(struct peer_token_value_v1) == 16, "peer_token_value_v1 ABI");
_Static_assert(sizeof(struct peer_endpoint_value_v1) == 32, "peer_endpoint_value_v1 ABI");
_Static_assert(sizeof(struct client_listener_key_v1) == 8, "client_listener_key_v1 ABI");
_Static_assert(sizeof(struct client_listener_v1) == 4, "client_listener_v1 ABI");
_Static_assert(sizeof(struct router_key_v1) == 40, "router_key_v1 ABI");
_Static_assert(sizeof(struct router_bridge_v1) == 20, "router_bridge_v1 ABI");
_Static_assert(sizeof(struct router_bridge_key_v1) == 8, "router_bridge_key_v1 ABI");
_Static_assert(sizeof(struct server_route_value_v1) == 40, "server_route_value_v1 ABI");
_Static_assert(sizeof(struct server_reverse_value_v1) == 64, "server_reverse_value_v1 ABI");
_Static_assert(sizeof(struct path_config_v1) == 24, "path_config_v1 ABI");
_Static_assert(sizeof(struct path_return_v1) == 8, "path_return_v1 ABI");
_Static_assert(sizeof(struct up_reflect_v1) == 72, "up_reflect_v1 ABI");
_Static_assert(sizeof(struct reflector_key_v1) == 8, "reflector_key_v1 ABI");
_Static_assert(sizeof(struct reflector_pool_v1) == 80, "reflector_pool_v1 ABI");
_Static_assert(sizeof(struct flowlet_v1) == 16, "flowlet_v1 ABI");
_Static_assert(sizeof(struct up_flowlet_key_v1) == 8, "up_flowlet_key_v1 ABI");
_Static_assert(sizeof(struct reflector_flowlet_key_v1) == 24, "reflector_flowlet_key_v1 ABI");
_Static_assert(sizeof(struct path_state_v1) == 8, "path_state_v1 ABI");
_Static_assert(sizeof(struct duplicate_key_v1) == 48, "duplicate_key_v1 ABI");
_Static_assert(sizeof(struct event_v1) == 32, "event_v1 ABI");
_Static_assert(sizeof(struct client_down_path_v1) == 24, "client_down_path_v1 ABI");
_Static_assert(sizeof(struct client_duplicate_key_v1) == 28, "client_duplicate_key_v1 ABI");
_Static_assert(sizeof(struct down_group_key_v1) == 24, "down_group_key_v1 ABI");
_Static_assert(sizeof(struct down_group_v1) == 16, "down_group_v1 ABI");
_Static_assert(sizeof(struct down_path_key_v1) == 24, "down_path_key_v1 ABI");
_Static_assert(sizeof(struct down_path_v1) == 96, "down_path_v1 ABI");
_Static_assert(sizeof(struct rate_bucket_v1) == 24, "rate_bucket_v1 ABI");
_Static_assert(sizeof(struct rate_bucket_key_v1) == sizeof(struct down_path_key_v1) &&
		       __builtin_offsetof(struct rate_bucket_key_v1, path_id) ==
			       __builtin_offsetof(struct down_path_key_v1, path_id),
	       "rate_bucket_key_v1 has the layout of down_path_key_v1");
_Static_assert(sizeof(struct path_counter_v1) == 16, "path_counter_v1 ABI");
_Static_assert(sizeof(struct path_counter_key_v1) == 24, "path_counter_key_v1 ABI");
_Static_assert(sizeof(struct path_counter_key_v1) == sizeof(struct down_path_key_v1) &&
		       __builtin_offsetof(struct path_counter_key_v1, path_id) ==
			       __builtin_offsetof(struct down_path_key_v1, path_id) &&
		       __builtin_offsetof(struct path_counter_key_v1, direction) ==
			       __builtin_offsetof(struct down_path_key_v1, padding),
	       "path_counter_key_v1 has the layout of down_path_key_v1");
_Static_assert(sizeof(struct path_src_v1) == 4, "path_src_v1 ABI");
_Static_assert(sizeof(struct bridge_config_v1) == 8, "bridge_config_v1 ABI");
_Static_assert(sizeof(struct bridge_allow_key_v1) == 12, "bridge_allow_key_v1 ABI");
_Static_assert(sizeof(struct event_limit_v1) == 16, "event_limit_v1 ABI");
