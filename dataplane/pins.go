package dataplane

// rebuiltPins are the maps whose content the daemon can lose: counters, and
// state that the daemon or its clients write again soon after a start. The
// loader removes the pin of such a map when its layout changed, so a new
// version starts over the pins of an old one. The client writes every slot of
// path_config at each start. v0.4.0 grew the drop counters and the egress path
// entries, and v0.4.1 grew the path slots. v0.4.6 gave the registered paths and
// the server routes a listen port. The clients register again within a
// refresh, and the routes come back with the next packet, while the port pool
// reconciles the target ports of the lost routes. v0.5.1 grew the egress path
// entries and the bridge maps, and gave the registered paths a source range
// in their padding. The client writes every slot of client_path_src and
// client_down_src at each start, like path_config. v0.5.3 added the path
// counters: client_path_counters only grows and the measurement uses its
// differences, and Go creates the entries of server_path_counters again when
// the paths register. v0.5.5 added the bandwidth limits: path_config,
// server_down_paths and server_down_groups grew, and the buckets of
// client_rate_buckets and server_rate_buckets start over with a fresh limit.
// The client writes its buckets at each start, and the server creates them
// again with the egress paths. v0.5.7 replaced the per-CPU cursors
// up_reflect_cursor and reflector_cursor of the per-packet balance mode with
// the flowlet maps up_reflect_flowlets and reflector_flowlets. A new map needs
// no entry here, and reconcilePinGeneration removes the pins of the old maps
// with the rest of the pins of an old build. v0.6.0 keyed path_groups by the
// node ID instead of the listen port, and gave client_endpoint_by_token the
// node of each endpoint. The client writes its groups at each start, and the
// loader repairs the peer routes whose reverse entry is gone, so their peers
// take new routes with their next packet.
//
// A pinned map that is not in this list must keep its layout, or the daemon
// does not start over its old pin. TestChangedPinsAreRebuilt checks this
// against the released versions in testdata/released_maps.json.
var rebuiltPins = []string{
	"stats", "event_limits", "path_config", "server_down_groups", "server_down_paths",
	"bridge_config", "bridge_addresses", "bridge_allow", "bridge_counters",
	"registered_paths", "server_route_by_key", "server_route_by_port",
	"client_path_src", "client_down_src",
	"client_path_counters", "server_path_counters",
	"client_rate_buckets", "server_rate_buckets",
	"path_groups", "client_endpoint_by_token",
}
