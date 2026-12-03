package dataplane

import (
	"testing"

	"github.com/cilium/ebpf"
)

func TestMupCollectionSpec(t *testing.T) {
	t.Parallel()

	spec, err := loadMup()
	if err != nil {
		t.Fatalf("loadMup: %v", err)
	}
	for _, name := range []string{"mup_client_ingress", "mup_server_ingress", "mup_bridge_ingress", "mup_test_parse"} {
		program := spec.Programs[name]
		if program == nil {
			t.Fatalf("missing program %q", name)
		}
		if program.Type != ebpf.SchedCLS {
			t.Fatalf("program %q type = %v, want SchedCLS", name, program.Type)
		}
	}

	wantMaps := map[string]struct {
		typeID     ebpf.MapType
		maxEntries uint32
	}{
		"client_config":            {ebpf.Array, 1},
		"server_config":            {ebpf.Array, 1},
		"server_ports":             {ebpf.Array, 1},
		"registration_by_key":      {ebpf.Hash, 4096},
		"registered_paths":         {ebpf.Hash, 32768},
		"client_peer_by_endpoint":  {ebpf.Hash, 4096},
		"client_endpoint_by_token": {ebpf.Hash, 4096},
		"client_routes_by_source":  {ebpf.Hash, 4096},
		"free_peer_tokens":         {ebpf.Queue, 4095},
		"server_route_by_key":      {ebpf.Hash, 41000},
		"server_route_by_port":     {ebpf.Hash, 41000},
		"free_target_ports":        {ebpf.Queue, 41000},
		"path_config":              {ebpf.Array, 8},
		"path_returns":             {ebpf.Array, 8},
		"path_groups":              {ebpf.Hash, 8},
		"path_state":               {ebpf.Array, 1},
		"duplicate_cache":          {ebpf.LRUHash, 16384},
		"encap_programs":           {ebpf.ProgramArray, 3},
		"stats":                    {ebpf.PerCPUArray, 29},
		"events":                   {ebpf.RingBuf, 256 * 1024},
		"event_limits":             {ebpf.Array, 29},
		"client_down_paths":        {ebpf.Array, 8},
		"client_path_src":          {ebpf.Array, 8},
		"client_down_src":          {ebpf.Array, 8},
		"client_duplicate_cache":   {ebpf.LRUHash, 16384},
		"server_down_groups":       {ebpf.Hash, 4096},
		"server_down_paths":        {ebpf.Hash, 32768},
		"bridge_config":            {ebpf.Array, MaxBridges},
		"bridge_addresses":         {ebpf.Hash, 64},
		"bridge_allow":             {ebpf.LPMTrie, 64 * MaxBridges},
		"bridge_counters":          {ebpf.PerCPUArray, 4},
		"client_path_counters":     {ebpf.PerCPUArray, 16},
		"server_path_counters":     {ebpf.PerCPUHash, 8192},
		"client_rate_buckets":      {ebpf.Array, rateMemberBase + 8*MaxPool},
		"server_rate_buckets":      {ebpf.Hash, 32768},
		"up_reflect_flowlets":      {ebpf.LRUHash, 16384},
		"reflector_flowlets":       {ebpf.LRUHash, 16384},
		"client_listeners":         {ebpf.Hash, 16},
		"router_keys":              {ebpf.Array, MaxRouterKeys},
		"router_index_node":        {ebpf.LRUHash, 4096},
		"router_bridges":           {ebpf.Array, MaxNodes},
		"router_bridge_by_target":  {ebpf.Hash, MaxNodes},
	}
	// The per-CPU cursors of the per-packet balance mode gave way to the
	// flowlet maps.
	for _, name := range []string{"up_reflect_cursor", "reflector_cursor"} {
		if spec.Maps[name] != nil {
			t.Errorf("map %q is still in the specification", name)
		}
	}
	for name, want := range wantMaps {
		m := spec.Maps[name]
		if m == nil {
			t.Errorf("missing map %q", name)
			continue
		}
		if m.Type != want.typeID || m.MaxEntries != want.maxEntries {
			t.Errorf("map %q = (%v, %d), want (%v, %d)", name, m.Type, m.MaxEntries, want.typeID, want.maxEntries)
		}
		if m.Pinning != ebpf.PinByName {
			t.Errorf("map %q pinning = %v, want PinByName", name, m.Pinning)
		}
	}
}
