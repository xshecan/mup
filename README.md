# MUP

MUP carries WireGuard traffic over several UDP or ICMP paths between two Linux hosts. It is for people who run their own WireGuard gateways.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset=".docs/images/packet-dark.svg">
  <img alt="Hexdump of one packet before and after a rewrite" src=".docs/images/packet-light.svg">
</picture>

This is one WireGuard keepalive on a UDP path. The MUP client rewrites it, and the packet keeps its 60 bytes and gets no tunnel header. The amber bytes hold the peer token, a number from 1 to 4095 that identifies the peer. WireGuard still encrypts and authenticates the payload from end to end.

A MUP client and a MUP server attach eBPF programs to the TCX ingress hook of Linux. The programs forward all data packets, and no data packet enters Go. Go runs the control plane: registration, path health, cleanup, and logs. The `mupctl` command shows the state of a running daemon and changes its paths.

## How it works

<picture>
  <source media="(prefers-color-scheme: dark)" srcset=".docs/images/overview-dark.svg">
  <img alt="MUP topology from peers to the target" src=".docs/images/overview-light.svg">
</picture>

Peers send to the MUP client, not to the real WireGuard server. The client gives each peer a peer token and writes it into three bytes that WireGuard always sends as zero. Then it sends the packet to the MUP server on one or more paths. The server clears the token and forwards the packet to the WireGuard target. Replies go back the same way.

If a path stops answering, the client moves traffic away from it. One server can serve many clients, and it forwards all of their traffic to one WireGuard target.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset=".docs/images/groups-dark.svg">
  <img alt="Two path groups that lead to two WireGuard targets" src=".docs/images/groups-light.svg">
</picture>

One client can also serve several WireGuard targets. A server entry, also called a path group, joins the paths to the MUP servers of one target. Each entry has a name. A peer selects its target with the port in its `Endpoint`. Entries can also share one port, and the router then picks the entry of each peer. See [Servers and the router](#servers-and-the-router).

<picture>
  <source media="(prefers-color-scheme: dark)" srcset=".docs/images/modes-dark.svg">
  <img alt="Failover, balancer, and repeater modes" src=".docs/images/modes-light.svg">
</picture>

Each group has one of three path modes. Failover uses the first healthy path. Balancer spreads the peers over the healthy paths. Repeater sends a copy on every healthy path, and the server keeps the first copy that arrives.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset=".docs/images/return-modes-dark.svg">
  <img alt="UDP and ICMP paths with direct or reflected replies" src=".docs/images/return-modes-light.svg">
</picture>

Each path has its own return mode. The optional `via RETURN_IP` after a path sets it, and the client `-r` flag sets it for each path without one. Without a return IP, the server replies directly with the transport of the path. On a UDP path, the server sends replies with the return IP as their source. On an ICMP path, the server sends an Echo Request to the return IP, and that host answers the client.

A group can also have separate ingress paths and egress paths, each with its own mode and health. The client picks the ingress path of each packet, and the server picks the egress path of each reply. See [Separate ingress and egress paths](#separate-ingress-and-egress-paths).

A bridge is a second host between a client and a server. It passes the ingress on to the server, and it sends the replies of the server to the client. See [Bridges](#bridges).

[PROTOCOL.md](PROTOCOL.md) describes every packet, map, timer, and drop reason.

## Requirements

- Linux 6.6 or later, with TCX and a bpffs mount at `/sys/fs/bpf`. The router needs the `bpf_loop` helper of Linux 5.17 or later, which Linux 6.6 includes
- Root, or the capabilities to load BPF programs, attach TCX links, open raw ICMP sockets, and bind sockets to interfaces
- IPv4 between the peers, the client, the server, and the target
- Go 1.27.3 or later to build, and clang/LLVM to change the BPF code

MUP does not attach XDP programs, and it has no fallback to legacy TC.

## Install

The release images are at `ghcr.io/xshecan/mup`. Each image has only `mup`, and its entry point is `mup`. The image has no `mupctl`.

```sh
docker pull ghcr.io/xshecan/mup:latest
```

Install `mupctl` on the host that runs the commands. Replace VERSION with a release tag, for example `v0.6.1`:

```sh
go install github.com/xshecan/mup/cmd/mupctl@VERSION
```

To use the Go packages in another module, add this module:

```sh
go get github.com/xshecan/mup@latest
```

## Quick start

The example uses one client host, one server host with two addresses, and a WireGuard server at 198.51.100.7.

1. Build the daemon and `mupctl`:

   ```sh
   go build ./cmd/mup
   go build ./cmd/mupctl
   ```

2. On the server host, start the server:

   ```sh
   sudo ./mup server -p 5000 -r 198.51.100.7:51820
   ```

3. On the client host, start the client with one UDP path and one ICMP path. The address 192.0.2.10 must be an address of the client host.

   ```sh
   sudo ./mup client -p 51820 \
     -u 203.0.113.5:5000/udp \
     -u 203.0.113.6:5000/icmp \
     -s 192.0.2.10
   ```

4. In the configuration of each WireGuard peer, set `Endpoint` to the client host and port 51820.

5. On the client host, make sure that the paths are healthy:

   ```sh
   sudo ./mupctl status
   ```

The WireGuard server then sees the MUP server as the endpoint of each peer. WireGuard accepts the new endpoint, because it authenticates each packet and not the address.

## Configuration file

The flags of the daemon configure one server, or one client with one group. A YAML file can do the same, and it can configure more groups. In the file, the list `servers` holds the groups, and each entry has a `server` name. The list `routes` of each entry holds its paths. The optional top-level `router` lets groups share a listen port. The file selects the role. The directory `configs` has one example for each role.

```sh
sudo ./mup --config configs/client.yaml
```

```yaml
client:
  advertise: 192.0.2.10
  servers:
    - server: alpha
      listen: 51820
      mode: failover
      routes:
        - 203.0.113.5:5000/udp
        - 203.0.113.6:5000/icmp
    - server: beta
      listen: 51821
      mode: repeater
      routes:
        - 198.51.100.20:6000/udp via 198.18.18.1
        - 198.51.100.20:6000/icmp via 198.18.19.9
```

```yaml
server:
  port: 5000
  target: 198.51.100.7:51820
```

| Key | Flag | Meaning |
| --- | --- | --- |
| `client.advertise` | `-s` | The advertised IP. |
| `client.control_socket` | `--control-socket` | Optional. The socket for `mupctl`. An empty value turns the socket off. |
| `client.servers[].server` | `--name` | The name of the group. It has 1 to 31 lowercase letters, digits, or hyphens, and it starts with a letter or a digit. The names in a client are unique. With the flags, the default is `default`. |
| `client.servers[].listen` | `-p` | Optional when the group has a router entry. The address where the group receives packets from its peers, as `PORT` or `IPV4:PORT`. A `PORT` alone means every local address. |
| `router.listen` | None | The address that the groups of the router share, as `PORT` or `IPV4:PORT`. See [Servers and the router](#servers-and-the-router). |
| `router.servers[].server` | None | The name of a group on the router. |
| `router.servers[].key` | None | The router key of the WireGuard server of that group, in the form `h1:BASE64`. Run `mupctl hash-key PUBLIC_KEY` to get it. Use `key` or `keys`, not both. |
| `router.servers[].keys` | None | A list of router keys for a group with more than one WireGuard server. An item is `h1:BASE64`, or a mapping with `name` and `key`. The list cannot be empty. |
| `router.servers[].name` | None | Optional. The name of the `key` of the entry. `mupctl peers` shows it in the KEY column. An entry with `keys` names each key in its list. See [Key names](#key-names). |
| `client.servers[].mode` | `--mode` | Optional. The path mode of the group. The default is `failover`. |
| `client.servers[].tolerance` | `--tolerance` | Optional. The loss tolerance of the group, as a percent from 0.1 to 100, for example `5%`. A path above the tolerance is degraded. The default is none. See [Loss tolerance and latency choice](#loss-tolerance-and-latency-choice). |
| `client.servers[].prefer` | `--prefer` | Optional. `latency` makes the failover mode pick the path with the lowest RTT. The values are `latency` and `order`. The default is `order`, which keeps the existing choice. In another mode, `latency` is rejected. |
| `client.servers[].ingress.tolerance`, `client.servers[].egress.tolerance` | `--ingress-tolerance`, `--egress-tolerance` | Optional. The loss tolerance of each direction, in place of the `tolerance` of the group. |
| `client.servers[].ingress.prefer`, `client.servers[].egress.prefer` | `--ingress-prefer`, `--egress-prefer` | Optional. The `prefer` setting of each direction, in place of the `prefer` of the group. |
| `client.servers[].ingress`, `client.servers[].egress` | `--ingress`, `--egress` | Optional. A `mode` and `routes` for each direction, in place of `mode` and `routes`. See [Separate ingress and egress paths](#separate-ingress-and-egress-paths). |
| `client.servers[].ingress.bridges`, `client.servers[].egress.bridges` | `--ingress-bridge`, `--egress-bridge` | Optional. The paths through a bridge in each direction. An egress bridge can have `via`. See [Bridges](#bridges). |
| `client.servers[].routes` | `-u` | The paths of the group, in the form of the `-u` flag. A path can end with `via RETURN_IP`. The server port of a path can be a range, `FIRST-LAST`. See [Server port ranges](#server-port-ranges). A path can also end with `src FIRST-LAST`. See [Source range](#source-range). A path can also end with `bw RATE`, and `per-member` after it. See [Bandwidth limit](#bandwidth-limit). |
| `server.port` | `-p` | The UDP ports and the ICMP Echo identifiers that the server accepts, as `PORT` or `FIRST-LAST`, for example `5000-6000`. |
| `server.target` | `-r` | The WireGuard target that receives all traffic. |
| `server.control_socket` | `--control-socket` | Optional. The socket for `mupctl`. An empty value turns the socket off. |
| `server.target_ingress` | `--target-ingress` | Optional. Delivers each packet into the ingress hook of the interface that holds the target address, from the advertised IP of the client. Use it for a target on the server host with its own TC program on that interface. An example is a WireGuard router with an eBPF fast path. |
| `bridge.server` | `-s` | The MUP server of a bridge. |
| `bridge.port` | `-p` | The UDP ports and the ICMP Echo identifiers that the bridge takes, as `PORT` or `FIRST-LAST`. |
| `bridge.allow` | `-a` | Optional. More senders of wrapped replies, as IPv4 CIDRs. Use it for a server behind NAT, for more servers, and for the return IPs of an egress bridge with `via`. |
| `bridge.control_socket` | `--control-socket` | Optional. The socket for `mupctl`. The default is `/run/mup/bridge.sock`. An empty value turns the socket off. |
| `control.listen` | None | Optional. The UDP address of the [control port](#control-port), as `PORT` or `IPV4:PORT`. The section works with every role. |
| `control.private_key` | None | The private key of the daemon, from `wg genkey`. |
| `control.public_key` | None | The public key of `mupctl`, from `wg pubkey`. |
| `bridges` | None | Optional. A list of up to 8 entries with the same keys as `bridge`, in place of `bridge`. A list needs a configuration file. See [More than one server](#more-than-one-server). |

The daemon does not start with an unknown key in the file. A value can use `${VARIABLE}`, or `${VARIABLE:default}` with a default value.

## Server port ranges

A filter on the network can drop the packets of one flow and pass the packets of the other flows. A path then gets no ACK on its server port, but another server port of the same server gets through. To let the client move such a path, give its route a range of server ports:

```yaml
routes:
  - 203.0.113.5:5000-5499/udp via 198.18.11.48/28
  - 203.0.113.5:5500-5999/udp via 198.18.5.0/28
  - 203.0.113.5:5000-5999/icmp via 198.18.11.48/28
```

The path starts on the first port of its range. If 10 REGISTER frames in a row get no answer, the client moves the path to a random other port of the range. The log shows the move. Each move without an answer doubles the wait for the next move, up to 16 times the first wait. An answer resets the wait. A server answer without a healthy reflector is an answer, so it does not move the path.

These rules apply to port ranges:

- The range must be inside the server ports, `server.port`, because the server ignores the other ports.
- The ranges of two routes to the same server with the same transport and interface must not share a port.
- The routes of two groups must not share a port of the same server.
- The client does not save a move. At the next start, each path starts on the first port of its range again.

## Separate ingress and egress paths

A path carries both directions: the server sends each reply back on the path of the latest ingress packet. To let each direction pick its own path, give the group an `ingress` block and a `egress` block instead of `mode` and `routes`:

```yaml
client:
  advertise: 192.0.2.10
  servers:
    - server: alpha
      listen: 51820
      ingress:
        mode: failover
        routes:
          - 203.0.113.5:5000-5099/udp
          - 203.0.113.5:5100/icmp
      egress:
        mode: balancer
        routes:
          - 203.0.113.5:5200/icmp via 198.51.100.0/28 per-packet
          - 203.0.113.6:5300/udp
```

The client picks the ingress path of each packet with the ingress mode. The server picks the egress path of each reply with the egress mode. An egress path that fails moves only the replies, and an ingress path that fails moves only the ingress.

An egress route has the form of a path, with these differences:

- `SERVER` is an address of the server host. A direct egress path sends the replies from it, and the server sends through the interface that holds it.
- `PORT` is one port of `server.port`. Without a source range, it is the UDP source port of the replies, or the identifier of ICMP replies.
- `via` is optional, as in a path. The server reflects the replies through the return IP or the pool.
- An egress route has no `%IFACE` and no port range.

An ingress route can take a `via`, which reflects the ingress to the server. See [Ingress reflect](#ingress-reflect). A client has up to 8 ingress paths and up to 8 egress paths in all groups.

The server probes each egress path every 2 seconds, through each member of a pool, and the client answers on an ingress path. An egress path, or a member of its pool, is healthy while these probes come back. So a reflector that answers the ping of the server but does not reach the client carries no replies. The server also sends each ACK on the egress paths, so an ingress path stays healthy even with no packet back on its own flow.

In the egress repeater mode, the server sends each reply on every healthy egress path, and the client passes the first copy to the peer. A server without egress path support ignores the egress paths, and its replies come back on the ingress paths.

### Ingress reflect

A `via` on an ingress route reflects the path, in the other direction from an egress route. The client sends the ingress to the via host, and the via host passes it to the server. So the server never sees the client address on the ingress, only the via host.

```yaml
      ingress:
        routes:
          - 198.18.3.88:9000/icmp via 198.18.17.9
          - 198.18.3.88:9100/icmp via 198.18.4.192/28 per-packet
          - 198.18.3.88:9200/udp via 198.18.5.10
```

These rules apply:

- An ICMP ingress route reflects. The client sends an Echo Request to the via host, with the server as the source. The via host then answers the server with an Echo Reply, and the server accepts the reply as the ingress.
- A UDP ingress route forges the source. The client sends to the server with the via as the source, because a plain host does not reflect a UDP packet.
- `via BASE/PREFIX`, with an optional `per-peer` or `per-packet` after it, reflects through a pool, as an egress route does. The default is `per-peer`. With `per-packet`, a peer keeps its member while its packets flow. When the packets of a peer pause for more than 10 ms, the peer moves to the next healthy member. The first member of a peer is the one that `per-peer` gives.
- A `via` on an ingress route is valid only in a group with `ingress` and `egress`. A symmetric route in `routes` keeps the return meaning of `via`.

The client sends each REGISTER reflected through every member, so the server registers one path for each member that reflects. The client keeps the members whose ACK comes back, and spreads the ingress over them. A member that stops reflecting loses its registration and drops out, so the path carries no ingress through a dead member.

The client must send a packet whose source is not the client address, which is the same spoofing that a reflected egress path needs. An old server rejects an ingress reflect REGISTER, so the path stays unhealthy.

## Source range

Every data packet that MUP sends has a source value. It is the UDP source port, or the ICMP Echo identifier. Without a source range, this value is fixed for each path:

- An ingress UDP packet leaves the client from the listen port of its group, or from the router port when the group has no listen of its own.
- An egress UDP packet leaves the server from the server port of the path.
- An ICMP packet of either direction has the server port of the path as its identifier.

A network can limit or block one flow and pass the other flows. To spread a path over many flows, end its route with `src FIRST-LAST`. Each data packet of the path then takes a random value of the range. A different value for each packet can also send the packets over different roads of the network, so they can arrive out of order.

```yaml
routes:
  - 198.18.3.99:9000/udp src 20000-29999
  - 198.18.3.99:9000/icmp via 198.18.4.192/28 per-packet src 20000-29999
```

```yaml
egress:
  bridges:
    - 198.18.13.188:5000/udp via 198.18.9.1 src 5000-50000
```

These rules apply:

- `FIRST` and `LAST` are between 1 and 65535. The route `src 6000` has a range of one value. The range comes after `via` and before `bridge`.
- The option works for UDP and ICMP, and for ingress and egress. On a route of a group without separate directions, the range applies to both directions. On a route in an `ingress` or `egress` block, it applies to that direction.
- The control frames keep the fixed port of the route. So the REGISTER frames no longer share one flow with the data of such a path.
- A UDP ingress path needs the option only on the client, because the server does not look at the source port. The other three cases need a server of v0.5.1 or later, like the client.
- The client accepts a UDP egress reply when its source port is in the range. Two UDP egress routes of one client from the same server address must not have overlapping ranges. A range must not hold the fixed port of another such route. The client refuses the configuration otherwise.
- An ICMP path with a range puts a path tag in the Echo sequence. Each side finds the path by the tag, so the identifier can vary. See [PROTOCOL.md](PROTOCOL.md).
- A bridge allows the option on most forms. See [Rules](#rules).
- A client behind NAT cannot use the option.
- A server before v0.5.1 refuses the REGISTER of a path with a range, so the path does not come up there.

`mupctl paths -o wide` shows the range of each path in the SRC column.

## Bandwidth limit

A bandwidth limit caps the data rate of one path. Some networks drop all traffic above a certain rate on one path. To keep a path under that rate, end its route with `bw RATE`. The client applies the limit to ingress paths, and the server applies it to egress paths.

```yaml
routes:
  - 203.0.113.5:9000/udp bw 10mbit
  - 203.0.113.5:9001/icmp via 198.51.100.0/28 per-packet bw 10mbit per-member
  - 203.0.113.5:9002/udp via 198.51.100.9 src 5000-50000 bw 500kbit bridge 192.0.2.7
bridges:
  - 192.0.2.7:9300/icmp via 198.51.100.0/28 bw 20mbit
```

The option comes after `via` and `src`, and before `bridge`. A path with a pool can add `per-member` right after the rate.

These rules apply to the rate:

- `RATE` is a positive number, decimals allowed, and a unit with no space. The units are `kbit`, `mbit`, and `gbit`, or `kbps`, `mbps`, and `gbps` as synonyms. The units are case-insensitive.
- The units are decimal. So 1 mbit is 1,000,000 bits per second.
- The rate is from 8 kbit to 100 gbit, and it must be a whole number of kbit. So `1.5mbit` is valid, and `8.5kbit` is not.
- The limit counts the IPv4 packets of the data on the path. Each packet counts its IPv4 total length. A path that wraps the packet for a bridge counts 20 bytes more.
- Control frames are not counted, and the limit never drops them.

`bw RATE` on a path with a pool sets one limit for the whole path. `bw RATE per-member` gives each member of the pool its own limit of RATE. It needs a `via`, and each member of the pool, or the one return IP of a `via`, has its own limit.

### Full paths

Room means that the limit of a path accepts the packet. A path without a limit always has room. A full path is a path with no room. The paths of a group then take the packets as follows:

- Failover: A full path spills its packets to the next path of the group, in the order of the failover mode.
- Balancer: The balancer sends a peer to its usual path. If that path is full, the packet spills to the next path with room. When every path of the direction has a limit, the balancer shares the peers in proportion to the rates. A path with twice the rate gets about twice the peers.
- Repeater: The repeater skips a full path. It sends the copy only on the paths with room.
- Per-member: A full member is skipped, and the next members of the pool take its packets in order. A path with no member that has room is full.

With `prefer latency`, the chosen path comes first. So a full chosen path spills too. A spill sends a packet on another path. Because two paths have different delays, packets of one peer can arrive out of order while a path is full.

When no path of the group has room, MUP drops the packet and counts the drop reason 26 `RATE_LIMIT`.

The limit lets a burst of about 50 milliseconds of the rate pass. After the burst, the path sends at its rate.

### Versions

An ingress limit needs a client of v0.5.5. An egress limit needs a client and a server of v0.5.5, and an older server ignores it. A bridge needs no update.

### What mupctl shows

- `mupctl paths -o wide` shows the limit in the BW column, before RATE. The column shows `10.0Mbit`, `10.0Mbit/member`, or `-` without a limit.
- On a server, `mupctl get clients -o wide` shows `bw 10.0Mbit`, or `bw 10.0Mbit/member`, after the address part of each EGRESS LIST entry. Only the entries with a limit show it.

## Bridges

A bridge is a second host between a client and a server. It runs `mup bridge`. It passes the ingress on to one MUP server, its `server`. It unwraps the replies of that server and of the senders in `bridge.allow`. A bridge can have up to 8 entries, each with its own server. See [More than one server](#more-than-one-server).

- An ingress bridge takes the packets of the client, in the same way as a server. It changes only the destination to its server, and it keeps the client address as the source. So the server gets the same packets as from the client, and it needs no change.
- An egress bridge sends the replies of the server. The server builds each reply as for an egress route and wraps it. For an ICMP entry with a via, the wrapper is an Echo Request that a reflector answers. For every other form, the wrapper is a UDP packet. The bridge removes the wrapper and sends the reply on to the client.

An egress bridge has four forms:

| Form | Where | What the bridge sends |
| --- | --- | --- |
| `SERVER:PORT/t via X bridge B` | `egress.routes` | The reply with the source that `via X` needs. The bridge spoofs. |
| `B:PORT/udp via X` | `egress.bridges` | The reply from the bridge address. The server spoofs a UDP wrapper. |
| `B:PORT/icmp via X` | `egress.bridges` | The reply from the bridge address. X reflects an Echo wrapper that the server spoofs. |
| `B:PORT/t` | `egress.bridges` | The reply from the bridge address. Nothing is spoofed. |

An ingress bridge is a `bridges` entry in `ingress`. The client configuration names each bridge, next to `routes`.

### The bridge spoofs

A route with a bridge suffix lets the bridge send the last leg with a spoofed source. Use it for a server whose network drops spoofed packets. The server wraps each reply as for an egress route with that `via`. It sends the wrapper from its own address to the bridge B. The bridge removes the wrapper and sends the reply with the source that the via needs. For UDP, it sends a packet with X as the source. For ICMP, it sends an Echo Request to X with the client as the source.

X is a return IP, or a return pool with an optional `per-peer` or `per-packet`. The suffix needs a `via`. The network of the bridge must let spoofed packets out. The route names the server for the reader. The client does not send that address to the server. Each server that gets the entry probes the bridge. In this example, the server cannot spoof, so the bridge 198.18.16.8 reflects its replies through the pool:

```yaml
client:
  advertise: 198.18.3.74
  servers:
    - server: alpha
      listen: 51820
      ingress:
        routes:
          - 198.18.1.95:9000/icmp
      egress:
        routes:
          - 198.18.1.95:9200/icmp via 198.18.4.192/28 bridge 198.18.16.8
```

```yaml
bridge:
  server: 198.18.1.95
  port: 9000-9399
```

### The bridge via

A `bridges` entry with a `via` lets the server spoof the wrapper. Use it when the network of the client treats packets from the server address badly, for example with a bandwidth limit on foreign sources. A host near the client then passes the replies on. The transport of the entry sets the form of the wrapper and the form of the last leg. For UDP, the server sends the wrapped reply to the bridge B, with X or a member of the pool as the source address. For ICMP, the server sends it to X or a member of the pool, and X reflects it to the bridge B. The bridge removes the wrapper and sends the reply to the client from its own address. For UDP, this is a packet from the bridge address and the port. For ICMP, it is an Echo Reply from the bridge address.

The bridge spoofs nothing, so its network needs no special rule. The network of the server must let the spoofed wrapper out. The bridge takes wrapped replies only from allowed sources, so it must list X, or the pool, in `bridge.allow`. For UDP, the host X never gets a packet. For ICMP, the host X gets one Echo Request for each reply, and it answers the bridge. In this example, the bridge 198.18.16.8 sends the replies, and the server wraps them from the pool:

```yaml
client:
  advertise: 198.18.3.74
  servers:
    - server: alpha
      listen: 51820
      ingress:
        routes:
          - 198.18.1.95:9000/icmp
      egress:
        bridges:
          - 198.18.16.8:9200/udp via 198.18.4.192/28
```

```yaml
bridge:
  server: 198.18.1.95
  port: 9000-9399
  allow:
    - 198.18.4.192/28
```

The UDP form needs a server and a client of v0.5.0 or later. The bridge needs no update for it. A server before v0.5.0 refuses the EGRESS_REGISTER of this form.

The ICMP form uses an Echo wrapper. The server sends an Echo Request to X, or to a member of the pool, with the bridge address B as the source. The Echo payload is the bridge header and the reply. The identifier of the Echo Request is the port of the entry. If the entry has a `src` range, the sequence is a random value of that range. Otherwise, the sequence is the same port. X answers with an Echo Reply to B, so the wrapper reaches the bridge from X, on the route of X. The bridge removes the 20 bytes of the wrapper, and it sends the reply to the client from its own address. The overhead is the same 20 bytes as for UDP.

When the route from the server to the bridge is long, but the route from X to the bridge is short, use this form. It also fits a network that passes only packets that X sends. X must answer an Echo Request of the full packet size. It must not rate-limit the Echo Requests too hard, so a pool is better than one router. The server keeps only the members of the pool that answer pings. The network of the server must let out a packet with the bridge address as the source. The bridge keeps the configuration of the UDP example. In this example, the server reflects the replies through the pool:

```yaml
client:
  advertise: 198.18.3.74
  servers:
    - server: alpha
      listen: 51820
      ingress:
        routes:
          - 198.18.1.95:9000/icmp
      egress:
        bridges:
          - 198.18.16.8:9300/icmp via 198.18.4.192/28 per-packet
```

The ICMP form needs a server and a bridge of v0.5.2 or later. The client needs v0.5.0 or later, as for the UDP form. An older bridge does not know the Echo wrapper, so the path stays unhealthy. Upgrade the bridge first, then the server. When the server gets v0.5.2, an entry `B:PORT/icmp via X` that ran with v0.5.0 or v0.5.1 changes its behavior. The server then reflects the wrapper through X, and it stops sending the forged UDP wrapper.

An older configuration can have an egress `bridges` entry with a `via` that means the first form. Move such an entry to `routes` with the server address and `bridge B`, or it gets the meaning of the second form. There is no alias.

### More than one server

A bridge can have up to 8 entries. Each entry has its own server, its own port range, and its own `allow` list. A configuration file writes the entries as a top-level `bridges` list:

```yaml
bridges:
  - server: 198.18.3.33
    port: 9000-9999
    allow:
      - 198.18.10.5/32
  - server: 198.18.8.46
    port: 5000-5005
    allow:
      - 198.18.9.0/24
```

These rules apply to the entries:

- The single `bridge` form still works, and it means one entry. A file with both `bridge` and `bridges` is an error.
- The port of a packet picks the entry. The port is the UDP destination port, or the ICMP Echo identifier. The port ranges of the entries must not overlap, and the daemon refuses a file with overlapping ranges. The same server can be in more than one entry.
- A plain ingress packet on a port of an entry goes to the server of that entry.
- The bridge accepts a wrapped reply on a port of an entry only from the server of that entry and from its `allow` list.
- The first entry sets the `control_socket` of the daemon. Another entry must not set a different one.
- The command line form `mup bridge -s SERVER -p PORTS` makes one entry. A list needs a configuration file.
- `mupctl status` shows a table with the columns SERVER, PORT and ALLOW, with one row for each entry. The packet counters and the drop counters are for the whole bridge.
- Servers and clients need no update. A bridge with a list needs mup v0.5.1 or later.

### Rules

A bridge entry has the form of a route, with the bridge address in place of the server address. These rules apply:

- An ingress bridge has no `via`. It can have a port range and `%IFACE`.
- An egress bridge has one port and no `%IFACE`. In `bridges`, it can have `via`. Without `via`, the bridge sends the replies from the bridge address and the server wraps them from its own address.
- The routes and the bridges of a direction share its 8 path slots, and the routes come first. So in the failover mode, a healthy route carries the traffic before a bridge.
- A route or a bridge entry can end with `src FIRST-LAST`. An ICMP ingress entry in `bridges` cannot have it, because the bridge finds its entry by the identifier. See [Source range](#source-range).
- A route or a bridge entry can end with `bw RATE`, and `per-member` after it. See [Bandwidth limit](#bandwidth-limit).
- On an egress path through a bridge with a range, a UDP wrapper to the bridge also takes a source port of the range. Its destination port stays the port of the entry. An Echo wrapper keeps the port of the entry as its identifier, and its sequence takes a value of the range.
- The `port` of the bridge must include the ports of all bridge entries. The bridge sends the ingress to the server of the entry that holds the port, on the same port.

The bridge takes wrapped replies from the server of their entry and from the ranges in the `allow` of that entry. So one entry can pass the replies of more than one server, with each server address in its `allow`. A server behind NAT reaches the bridge from its NAT address, so put that address in `bridge.allow`. The bridge passes every other packet to the kernel, so a normal ping to the bridge still gets its reply.

An egress bridge starts unhealthy, because a client does not know which server a bridge serves. Each server that gets the egress bridge probes it, and only the probes of an allowed server come back. For the bridge via, the server probes the path through each member. Each PROBE names its member in the return IP field. The client copies that member into the PROBE_REPLY. For the other forms, the reply names the packet source. A dead bridge makes its ingress paths and its egress paths unhealthy.

The wrapper adds 20 bytes to each reply between the server and the bridge. The largest WireGuard message on an egress bridge is thus the path MTU minus 48 bytes. At a path MTU of 1500, this is a WireGuard MTU of 1420, the WireGuard default. The server drops a larger reply and counts reason 25 (`BRIDGE_SIZE`). The ingress through a bridge has no wrapper.

The bridge host needs IPv4 forwarding (`net.ipv4.ip_forward=1`), because the bridge program uses the route lookup of a forwarded packet. Without it, the bridge does not start.

## Several WireGuard targets

To reach several WireGuard targets from one client, do these steps:

1. For each target, start one or more MUP servers that forward to that target.
2. In the client configuration file, add one entry under `servers` for each target. Give it a `server` name and a `listen` port. Add the routes to the servers of that target.
3. In the configuration of each WireGuard peer, set the port in `Endpoint` to the `listen` port of its group.

To let several targets share one port, use the [router](#servers-and-the-router).

These rules apply to groups:

- All servers of a group must forward to the same target, because a WireGuard handshake fails against another identity.
- A server address and port can be in one group only.
- Two groups can use the same server host, through different ports or different addresses of it. The server keeps the listen port of each path, so each group gets its replies on its own paths. Both groups then reach the target of that server. This needs a server of v0.4.6 or later. Groups on the router share one listen port on the wire, so they cannot use the same server host. See [Limits of the router](#limits-of-the-router).
- A client has at most 8 groups and router bridges together.
- All groups share the 8 paths and the 4095 peers of a client.
- If no path of a group is healthy, its peers have no path. MUP does not move them to another group, because that group leads to another target.

## Servers and the router

A client with several WireGuard targets can give each target its own listen port. The port in the `Endpoint` of a peer then selects the target. Some peers cannot change their port, for example when many peers use one port. The router lets all groups share one listen port. It picks the group of each peer from its WireGuard handshake.

A WireGuard handshake initiation is the first packet of a session. It carries a field named mac1. The sender computes mac1 from the public key of the WireGuard server that it contacts. The client program computes the same value for the key of each group on the router. The group whose value equals the mac1 gets the peer. The client needs no private key. It needs only a hash of the public key, which is the router key.

### Get the router key

Run `mupctl hash-key` with the public key of the WireGuard server of the group. This is the key that `wg pubkey` prints on the target. The command needs no daemon.

```sh
mupctl hash-key PUBLIC_KEY
```

The output has the form `h1:BASE64`. Put it in the `key` of the router entry, or in its `keys` list. The hash cannot give back the public key. A raw WireGuard key in the `key` field is an error:

```text
this looks like a raw WireGuard key. Run mupctl hash-key PUBLIC_KEY and put the h1: value here
```

### Example

```yaml
client:
  advertise: 192.0.2.10
  servers:
    - server: alpha
      mode: failover
      routes:
        - 203.0.113.5:5000/udp
        - 203.0.113.6:5000/icmp
    - server: beta
      listen: 51821
      mode: repeater
      routes:
        - 198.51.100.20:6000/udp via 198.18.18.1
router:
  listen: 51900
  servers:
    - server: alpha
      key: h1:BASE64_OF_THE_HASH
    - server: beta
      key: h1:BASE64_OF_THE_HASH
```

In this example, `alpha` has no `listen`, so its peers use port 51900 only. The group `beta` has its own port, 51821, and it is also on the router. So its peers can use port 51821 or port 51900.

### Several keys for one server

One group can lead to several WireGuard servers, for example when the target host runs three WireGuard interfaces. Each WireGuard server has its own public key, so the group needs one router key for each. An entry takes `key` for one key, or `keys` for a list of keys. An entry cannot have both, and a `keys` list cannot be empty. You can also repeat the entry of a server. All entries of one server form one node, and their keys join.

```yaml
router:
  listen: 51900
  servers:
    - server: alpha
      keys:
        - h1:BASE64_OF_THE_FIRST_HASH
        - h1:BASE64_OF_THE_SECOND_HASH
        - h1:BASE64_OF_THE_THIRD_HASH
    - server: beta
      key: h1:BASE64_OF_THE_FOURTH_HASH
```

A handshake that matches any of the three keys of `alpha` goes to `alpha`. A handshake that matches the key of `beta` goes to `beta`. The client needs Linux 5.17 or later for this, because the router walks the keys with the `bpf_loop` helper.

### Key names

A key can have a name, which shows which WireGuard server a peer uses. An entry with `key` takes the name in `name`. An item of a `keys` list can be a mapping with `name` and `key`. A key without a name is also correct.

```yaml
router:
  listen: 51900
  servers:
    - server: alpha
      keys:
        - name: first
          key: h1:BASE64_OF_THE_FIRST_HASH
        - name: second
          key: h1:BASE64_OF_THE_SECOND_HASH
        - h1:BASE64_OF_THE_THIRD_HASH
    - bridge: 127.0.0.1:51830
      name: local
      key: h1:BASE64_OF_THE_FOURTH_HASH
```

`mupctl peers` shows the name in the KEY column. The name is the name of the key that matched the last handshake initiation of the peer:

```text
$ sudo mupctl peers
TOKEN   SERVER                  KEY      PEER                  LOCAL              INTERFACE   IDLE
1       alpha                   first    198.51.100.44:41000   192.0.2.10:51900   eth0        2s
2       alpha                   -        198.51.100.45:39112   192.0.2.10:51900   eth0        14s
3       bridge 127.0.0.1:51830  local    203.0.113.90:51820    192.0.2.10:51900   eth0        1m35s
```

A name has the form of a server name: 1 to 31 lowercase letters, digits, or hyphens, with a letter or a digit first. Two keys can have the same name. An entry with `keys` cannot have `name`, because each key of the list takes its own name. YAML comments cannot give a name, because the configuration loader drops them.

### How the router works

- A handshake initiation on the router port goes to the group with the matching key. If no key matches, MUP drops the packet and counts the drop reason 27 `ROUTER_NO_MATCH`.
- A packet from a known peer endpoint follows the record of that endpoint.
- A peer can change its address, for example when it roams. Its transport packets then come from an unknown endpoint. The client learns the receiver index of each session from the handshake response of the server. It uses that index to find the group of the peer. If the index is unknown, MUP drops the packet and counts the drop reason 28 `ROUTER_UNKNOWN`. The peer then sends a new handshake, and the router finds its group.
- A group without a `listen` sends the router port to its MUP servers, as its listen port.
- The wire protocol does not change, and the MUP servers need no update.

### Limits of the router

- A group needs a `listen`, a router entry, or both. The daemon does not start without one of them.
- A `server` name is 1 to 31 lowercase letters, digits, or hyphens. It starts with a letter or a digit.
- A client has at most 8 groups and router bridges together.
- The `listen` addresses of two groups must not overlap, and no `listen` can overlap the router `listen`. A port on every local address overlaps the same port on one address.
- Each router entry names a group of the client or a router bridge target. A group can have several entries, and their keys join. No two keys can be the same, in one entry or in two.
- A router has at most 32 keys in all entries together. The limit of 8 groups and router bridges stays.
- A group without a `listen` sends the router port in its frames. Two such groups must not use the same MUP server address. A MUP server knows one group for each listen port of a client.
- Each router entry needs a `key` or a `keys` list, not both. The router needs at least one entry.
- A key name has the form of a server name. The `name` of an entry works only with `key`.

### Router bridge

A router bridge is a router entry that sends its peers straight to a WireGuard endpoint. It uses no MUP paths and no MUP server. The endpoint can run on the client host or on another host. The client changes the addresses of each packet in BPF, which is NAT. This entry is the router bridge. It is not the MUP bridge role that the [Bridges](#bridges) section describes.

A router bridge has a `bridge` key with an IPv4 `IP:PORT` in place of a `server` name. It also needs the `key` of the WireGuard server that runs at the target, or a `keys` list when the target has several WireGuard servers. Get each key with `mupctl hash-key`, as above.

```yaml
client:
  advertise: 192.0.2.10
  servers:
    - server: alpha
      mode: failover
      routes:
        - 203.0.113.5:5000/udp
router:
  listen: 51820
  servers:
    - server: alpha
      key: h1:BASE64_OF_THE_HASH
    - bridge: 127.0.0.1:51830
      key: h1:BASE64_OF_THE_HASH
```

Here a handshake with the mac1 of the first key goes to `alpha` over its MUP paths. A handshake with the mac1 of the second key goes to the WireGuard that listens on 127.0.0.1:51830.

A router bridge can have several keys in the same way as a server. Entries with the same `bridge` target form one router bridge, and their keys join:

```yaml
router:
  listen: 51820
  servers:
    - server: alpha
      key: h1:BASE64_OF_THE_HASH
    - bridge: 127.0.0.1:51830
      keys:
        - h1:BASE64_OF_THE_FIRST_HASH
        - h1:BASE64_OF_THE_SECOND_HASH
```

How the NAT works:

- The target sees the source address of the route to it. For a loopback target, this is 127.0.0.1.
- The target sees the source port 61440 plus the peer token. Tokens run from 1 to 4095, so the ports run from 61441 to 65535. Each peer has its own port.
- The packet keeps its WireGuard bytes. The client writes no MUP token into it.
- The peer sees every reply from the router listen address.
- A reply from the target to a port with no known peer is dropped. MUP counts the drop reason 14 `ROUTE_MISS`.

Rules for a router bridge:

- A local WireGuard must listen on its own port, such as 51830. It must not use the router port. The client can bind the router port for its control frames.
- Keep the ports 61441 to 65535 out of `net.ipv4.ip_local_port_range` on the client host. A local program that uses one of these ports can then not clash with a peer.
- An entry has one of `server` and `bridge`.
- A router bridge needs an IPv4 target, not 0.0.0.0, and a port from 1 to 65535.
- Entries with the same target form one router bridge. No two keys can be the same. The router has at most 32 keys in all.
- Servers and router bridges together count toward the limit of 8. A router bridge counts once, however many keys it has. The servers take the first IDs, and the router bridges take the next IDs.
- The client still needs at least one server with routes.
- A router bridge has no registration, paths, or health.

mupctl and the API call a router bridge `bridge IP:PORT`, for example `bridge 127.0.0.1:51830`. `mupctl status` and `mupctl groups` show the router bridges in a table with the columns NAME, TARGET, SOURCE, KEYS, and PEERS. The KEYS column shows the number of router keys of the router bridge. The source is the address that the client sends from. A peer on a router bridge shows this name as its server. The flag `--server` does not accept a router bridge, because a router bridge has no paths or modes.

## Docker Compose

The file `compose.yaml` runs one role on each host, and a profile selects the role. Each role reads its [configuration file](#configuration-file) from the directory `configs`. The container uses the host network, because TCX attaches to the interfaces of the host. It runs in privileged mode, because the daemon loads BPF programs and writes pins under `/sys/fs/bpf`. The image has only `mup`. Install `mupctl` as in [Install](#install).

1. In `configs/server.yaml` and `configs/client.yaml`, replace the example addresses with your addresses.

2. On the server host, start the server:

   ```sh
   docker compose --profile server up -d --build
   ```

3. On the client host, start the client:

   ```sh
   docker compose --profile client up -d --build
   ```

4. On the client host, make sure that the paths are healthy. The command needs `mupctl` on the host. The socket `/run/mup/client.sock` is shared with the container through a volume.

   ```sh
   sudo mupctl status
   ```

   A daemon with a [control port](#control-port) has no socket. Use a context with `mupctl` instead.

To run a bridge, put its configuration in `configs/bridge.yaml`, and start it on the bridge host with `docker compose --profile bridge up -d --build`.

Do not use `docker compose down` to remove MUP from a host. The TCX links stay attached after the container stops, and they keep forwarding with the last state. To remove MUP, stop the container and do the steps in [Restart and removal](#restart-and-removal).

## Command reference

The command `mup --config FILE` reads a [configuration file](#configuration-file). The flags below configure the daemon without a file.

### Client

```text
mup client -p LISTEN_PORT -u "SERVER_IP[%IFACE]:PORT[-LAST]/udp|icmp [via RETURN_IP] [src FIRST-LAST] [bw RATE [per-member]]" [-u ...] -s CLIENT_IP
           [-r RETURN_IP] [--mode failover|balancer|repeater] [--tolerance PERCENT] [--prefer latency|order]
           [--name NAME] [--control-socket PATH]
mup client -p LISTEN_PORT --ingress "SERVER_IP[%IFACE]:PORT[-LAST]/udp|icmp [via RETURN_IP] [src FIRST-LAST] [bw RATE [per-member]]" [--ingress ...]
           --egress "SERVER_IP:PORT/udp|icmp [via RETURN_IP] [src FIRST-LAST] [bw RATE [per-member]] [bridge BRIDGE_IP]" [--egress ...] -s CLIENT_IP
           [--ingress-bridge "BRIDGE_IP[%IFACE]:PORT[-LAST]/udp|icmp [src FIRST-LAST] [bw RATE [per-member]]"] [--ingress-bridge ...]
           [--egress-bridge "BRIDGE_IP:PORT/udp|icmp [via RETURN_IP] [src FIRST-LAST] [bw RATE [per-member]]"] [--egress-bridge ...]
           [--ingress-mode MODE] [--egress-mode MODE]
           [--ingress-tolerance PERCENT] [--ingress-prefer latency|order]
           [--egress-tolerance PERCENT] [--egress-prefer latency|order] [--name NAME] [--control-socket PATH]
```

| Flag | Value | Meaning |
| --- | --- | --- |
| `-p` | port | The UDP port where the client receives WireGuard packets from the peers. |
| `--name` | name | Optional. The name of the one group that the flags make. The default is `default`. The flags have no router, so use a configuration file for that. |
| `-u` | `SERVER_IP[%IFACE]:PORT/udp` or `/icmp`, then optionally `via RETURN_IP` | One path to a server. Repeat the flag for up to 8 paths. The optional `%IFACE` binds the path to one interface. The optional `via RETURN_IP` sets the return IP of the path. `PORT` can be a range `FIRST-LAST`, see [Server port ranges](#server-port-ranges). The optional `src FIRST-LAST` sets the [source range](#source-range). The optional `bw RATE`, and `per-member` after it, sets the [bandwidth limit](#bandwidth-limit). |
| `-s` | IPv4 | The advertised IP. It must be an address of the client host, and no other active client of the server can use it. |
| `-r` | IPv4 | Optional. The return IP of each `-u` path without its own `via`. On UDP paths, it is the spoofed source of replies. On ICMP paths, it is the reflector host. |
| `--mode` | `failover`, `balancer`, `repeater` | The path mode. The default is `failover`. |
| `--ingress` | `SERVER_IP[%IFACE]:PORT/udp` or `/icmp` | One ingress path of a group with separate egress paths. It can end with `via RETURN_IP`, `src FIRST-LAST`, and `bw RATE [per-member]`. Use it with `--egress`, and not with `-u`. |
| `--egress` | `SERVER_IP:PORT/udp` or `/icmp`, then optionally `via RETURN_IP`, `src FIRST-LAST`, `bw RATE [per-member]`, and `bridge BRIDGE_IP` | One egress path. With `bridge BRIDGE_IP`, the bridge spoofs the reply, and `via` is required. See [Separate ingress and egress paths](#separate-ingress-and-egress-paths) and [Bridges](#bridges). |
| `--ingress-bridge`, `--egress-bridge` | `BRIDGE_IP:PORT/udp` or `/icmp` | One ingress path or egress path through a bridge. An egress bridge can end with `via RETURN_IP`, and then the server spoofs the wrapper. Both can end with `src FIRST-LAST` and `bw RATE [per-member]`. See [Bridges](#bridges), [Source range](#source-range), and [Bandwidth limit](#bandwidth-limit). |
| `--ingress-mode`, `--egress-mode` | `failover`, `balancer`, `repeater` | The ingress mode and the egress mode. The default is `failover`. |
| `--tolerance`, `--ingress-tolerance`, `--egress-tolerance` | percent, for example `5%` | The loss tolerance of the group, or of one direction. See [Loss tolerance and latency choice](#loss-tolerance-and-latency-choice). |
| `--prefer`, `--ingress-prefer`, `--egress-prefer` | `latency`, `order` | The path choice of the failover mode of the group, or of one direction. The default is `order`. |
| `--control-socket` | path | The socket for `mupctl`. The default is `/run/mup/client.sock`. An empty value turns the socket off. |

### Server

```text
mup server -p PORT[-LAST] -r TARGET_IP:TARGET_PORT [--target-ingress] [--control-socket PATH]
```

| Flag | Value | Meaning |
| --- | --- | --- |
| `-p` | port or range | The UDP ports and the ICMP Echo identifiers that the server accepts, as `PORT` or `FIRST-LAST`. |
| `-r` | IPv4:port | The WireGuard target that receives all traffic. |
| `--target-ingress` | | Optional. Delivers each packet into the ingress hook of the target interface. See the `server.target_ingress` key. |
| `--control-socket` | path | The socket for `mupctl`. The default is `/run/mup/server.sock`. An empty value turns the socket off. |

There are no authentication keys. WireGuard authenticates the payload end to end.

### Bridge

```text
mup bridge -s SERVER_IP -p PORT[-LAST] [-a CIDR] [-a ...] [--control-socket PATH]
```

| Flag | Value | Meaning |
| --- | --- | --- |
| `-s` | IPv4 | The MUP server of the bridge. |
| `-p` | port or range | The UDP ports and the ICMP Echo identifiers that the bridge takes, as `PORT` or `FIRST-LAST`. |
| `-a` | IPv4 CIDR | Optional. One more source range of the server. Repeat the flag for more ranges. |
| `--control-socket` | path | The socket for `mupctl`. The default is `/run/mup/bridge.sock`. An empty value turns the socket off. |

## mupctl

`mupctl` talks to a running daemon over its control socket, or over its [control port](#control-port). It works in the style of kubectl. It shows the health of the paths, the connected peers, and the drop counters. On a client, it also adds and removes paths and changes the path mode of a group. The command `mupctl hash-key` needs no daemon.

| Command | Role | What it does |
| --- | --- | --- |
| `mupctl status` | all | Shows an overview. A client lists its groups and paths, and a server lists its clients. A bridge shows its server and the packets that it sent in each direction. A bridge with more than one entry shows a table with the columns SERVER, PORT and ALLOW, with one row for each entry. The packet counters and the drop counters are for the whole bridge. |
| `mupctl groups` | client | Lists the groups with their name (SERVER), listen address, mode, healthy paths, and peers. The LISTEN column shows the own listen address of the group, `router` for the router listener, or both. A group with more than one router key shows `router (3 keys)`, with its key count. |
| `mupctl paths` | client | Lists the paths with their server port, return IP, state, the age of the last answer, round-trip time, and loss. With `-o wide`, it also shows the port range, the source range (SRC), the priority, and the missed ACKs. It also shows the average RTT, the jitter, the data loss, the probe loss, the bandwidth limit, and the rate. |
| `mupctl members` | both | Lists the pool members of ingress paths on a client and egress paths on a server, with their state, RTT, jitter, and probe loss. See [Path measurement](#path-measurement). |
| `mupctl peers` | both | Lists the WireGuard peers of a client, or the peer routes of a server. |
| `mupctl clients` | server | Lists the registered clients with their paths, peers, and lease. |
| `mupctl reflectors` | server | Lists the members of the return pools and their health. |
| `mupctl drops` | all | Lists the nonzero drop counters. |
| `mupctl reset drops` | all | Sets every drop counter to zero. The counters also start from zero at each new map, for example after an upgrade that changes their layout. |
| `mupctl add path SERVER[%IFACE]:PORT[-LAST]/udp [via RETURN_IP]` | client | Adds a path to a group. The value uses the form of the `-u` flag. |
| `mupctl delete path ID` | client | Removes a path. |
| `mupctl set mode repeater` | client | Changes the path mode of a group to `failover`, `balancer`, or `repeater`. |
| `mupctl hash-key PUBLIC_KEY` | none | Prints the `h1:` router key of the WireGuard public key. It needs no daemon. See [Servers and the router](#servers-and-the-router). |
| `mupctl add path --egress SERVER:PORT/udp [via RETURN_IP]` | client | Adds an egress path to a group with separate egress paths. `delete path --egress ID` removes one, and `set mode --egress MODE` changes the egress mode. |
| `mupctl add path --bridge BRIDGE:PORT/udp` | client | Adds an ingress path through a bridge. With `--egress`, it adds an egress path through a bridge, and `via RETURN_IP` makes the server spoof the wrapper. `delete path` removes either one. |
| `mupctl add path --egress "SERVER:PORT/udp via RETURN_IP bridge BRIDGE"` | client | Adds an egress path where the bridge spoofs the reply. |

On a client, `mupctl status` prints this overview:

```text
$ sudo mupctl status
Role:     client
IP:       192.0.2.10
Uptime:   3h12m
Paths:    2/3 healthy, generation 7
Peers:    3
Tokens:   3/4095
Drops:    37 (NO_PATH 30, WG_LENGTH 7)

SERVER   LISTEN           MODE       PATHS         PEERS
alpha    51820            failover   2/2 healthy   2
beta     51821, router    repeater   0/1 healthy   1

ID   SERVER   ADDRESS              TRANSPORT   VIA           INTERFACE   STATE       SEEN        RTT       LOSS
0    alpha    203.0.113.5:5000     udp         -             eth0        active      4s ago      12.3ms    0.0%
1    alpha    203.0.113.6:5000     icmp        -             eth1        standby     7s ago      18.7ms    0.4%
2    beta     198.51.100.20:6000   udp         198.18.18.1   eth2        unhealthy   2m10s ago   64.1ms    -
```

The STATE column joins the health of a path and its use. A healthy path is `active` while its group sends traffic on it, and `standby` while it waits. In failover mode, only the first healthy path of the group is active. The SEEN column shows the age of the last answer of the server. The RTT column shows the time from a REGISTER to its ACK. For an egress path, the time starts with a REGISTER on the active ingress path of the group. It ends when the ACK arrives on that egress path. The LOSS column is described in [Path measurement](#path-measurement).

```text
$ sudo mupctl peers
TOKEN   SERVER   KEY   PEER                  LOCAL              INTERFACE   IDLE
1       alpha    -     198.51.100.44:41000   192.0.2.10:51820   eth0        2s
2       alpha    -     198.51.100.45:39112   192.0.2.10:51820   eth0        14s
3       beta     -     203.0.113.90:51820    192.0.2.10:51821   eth0        1m35s
```

The KEY column shows the name of the router key of the peer. See [Key names](#key-names).

A peer counts as connected until it is idle for 180 seconds. Then its route expires.

These flags work with every command:

- `-o wide` adds columns, for example the priority and missed ACKs of each path.
- `-o json` prints the raw API response.
- `-w` asks the daemon again and shows the output every second. It works with `status`, `get`, and the list commands.
- `-f` follows the new lines of `logs`. With `status`, `get`, and the list commands, `-f` is the same as `-w`.

Each list command also works after `get`, for example `mupctl get paths`, as in earlier versions.
- `--socket PATH` selects the daemon on a Unix socket. Without it, `mupctl` uses a [context](#control-port), or else `$MUP_SOCKET`, then the one default socket that exists.
- `--context NAME` selects the daemon of a context. Do not use it together with `--socket`.
- `--server NAME` selects the group for `add path` and `set mode`. A client with one group does not need it.

These rules apply to path changes:

- A new path stays unhealthy until the server answers its first REGISTER. This usually takes less than one second.
- A client has at most 8 paths in all groups.
- `mupctl` does not remove the last path of a group. Add the new path first.
- `mupctl` does not add or remove groups. To change the groups, edit the configuration file and restart the daemon.
- The changes last until the daemon restarts. The daemon then uses its flags or its configuration file again.

Run `mupctl` as root when it uses the socket. The daemon creates the socket at each start, with mode 0660 and root as the owner. A command over the control port needs no root, because the keys give the access.

## Control port

The control port is one UDP port that gives `mupctl` the control API of a daemon. It works on a client, a server, and a bridge. `mupctl` sends each command as one encrypted UDP packet. There is no handshake and no session. The [protocol](PROTOCOL.md#control-port) has the packet formats.

The daemon answers only the one public key of its configuration. A packet that does not authenticate gets no reply, so the port gives no sign of a service. Authentication uses keys, not source addresses.

### Daemon configuration

Add a `control` section to the YAML file of the daemon:

```yaml
control:
  listen: 6766
  private_key: wMLcfGq1DuQXjJ8C0y9SfsmeOQy3Cz9Xm0q5q6u2Q2g=
  public_key: Gk3rQ1f2m8k0o3sJ8lV1n5b7c9d1e3f5h7j9l1n3p5s=
```

| Key | Meaning |
| --- | --- |
| `listen` | The UDP address, as `PORT` or `IPV4:PORT`. A `PORT` alone means every local address. |
| `private_key` | The private key of this daemon. |
| `public_key` | The public key of `mupctl`. |

The three keys are all required. The port must not overlap a UDP port that the same configuration uses: a client `listen`, the router `listen`, the server ports, or the bridge ports. The values above are examples only. Make your own keys.

With a control port, the daemon behaves in two new ways:

- The daemon creates no Unix socket, and it ignores `--control-socket`.
- The daemon writes its logs only to memory. It keeps the last 10000 lines. See [Logs over the control port](#logs-over-the-control-port).

A daemon without a `control` section keeps the Unix socket and its normal log output.

### Keys

The keys are Curve25519 keys in the WireGuard format. Make them with `wg genkey` and `wg pubkey`. You need one key pair for `mupctl` and one key pair for each daemon.

```sh
# The key pair of mupctl, once
wg genkey | tee mupctl.key | wg pubkey > mupctl.pub

# The key pair of each daemon, on that daemon host
wg genkey | tee daemon.key | wg pubkey > daemon.pub
```

Use the content of `daemon.key` as `control.private_key`, and the content of `mupctl.pub` as `control.public_key` on every daemon. Give the content of `daemon.pub` to `mupctl` as the public key of the context. One private key of `mupctl` works for every context. `mupctl` never makes keys.

### Contexts

A context names one daemon. `mupctl` reads its contexts from a file. It looks for the file in this order:

1. `$MUPCTL_CONFIG`
2. `$XDG_CONFIG_HOME/mup/config.yaml`
3. `~/.config/mup/config.yaml`

The file holds the private key of `mupctl`, so its mode must be 0600. `mupctl` refuses a file that other users can open. Write the file with the `private_key` from `wg genkey`:

```yaml
current: alpha
private_key: 0Fk1o2p3q4r5s6t7u8v9w0x1y2z3A4B5C6D7E8F9G0H=
contexts:
  - name: alpha
    address: 192.0.2.10:6766
    public_key: Gk3rQ1f2m8k0o3sJ8lV1n5b7c9d1e3f5h7j9l1n3p5s=
  - name: beta
    address: 198.51.100.20:6766
    public_key: Hq4sR2g3n9l1p4tK9mW2o6c8d0e2f4g6i8k0m2o4q6t=
```

The `address` is `HOST:PORT`. The host is an IPv4 address or a DNS name. The `public_key` is the public key of that daemon. Use these commands to manage the contexts. They need no daemon.

| Command | What it does |
| --- | --- |
| `mupctl context list` | Lists the contexts. A `*` marks the current one. |
| `mupctl context use NAME` | Makes NAME the current context. |
| `mupctl context add NAME --address HOST:PORT --public-key BASE64` | Adds a context. The first context becomes the current one. |
| `mupctl context remove NAME` | Removes a context. |
| `mupctl context show` | Shows the current context, with its address and both public keys. |

The command `context add` needs a `private_key` in the file. Put the key there first. `mupctl` never makes a key.

### Choosing the daemon

For each command, `mupctl` picks the daemon in this order:

1. `--socket PATH` selects the Unix socket.
2. `--context NAME` selects the control port of that context.
3. The `current` context of the file selects its control port.
4. Without a file, or without a current context, `mupctl` uses the Unix socket, as before.

Do not use `--socket` and `--context` together. A command with a context fails if the file has no `private_key`, or if the context does not exist.

```sh
mupctl status
mupctl --context beta status
mupctl --socket /run/mup/client.sock status
```

### Logs over the control port

With the control port on, the daemon keeps its log lines in a ring in memory. The ring holds the newest 10000 lines, and a restart of the daemon clears it. The request `GET /v1/logs` reads the ring. The command `mupctl logs` calls it:

```sh
mupctl logs                # every line that the daemon keeps
mupctl logs --tail 100     # the last 100 lines
mupctl logs --tail 100 -f  # the last 100 lines, then new lines every second
```

The flag `-f` asks for new lines once each second until you stop it. `-o json` prints each line as a JSON object with its sequence number. A daemon without a control port also keeps the ring, and it still writes to its normal log output.

### Limits and failures

- The daemon takes at most 50 packets each second from one source address and 500 each second from all addresses. It drops the rest without a reply.
- A command and its reply have fixed sizes. See [Limits of the control port](PROTOCOL.md#limits-of-the-control-port).
- `mupctl` sends a command up to three times and waits 2 seconds for each reply. If no complete reply comes, it prints `no answer from ADDRESS`.
- The daemon gives no reason for a drop. A wrong key, a wrong address, a clock more than 30 seconds off, and a blocked port all give `no answer`. Check the keys and the clocks first.

## Path measurement

MUP measures the loss and the round trip time of each path and of each pool member. The measurement alone changes no path choice. A group uses the values only with the keys of [Loss tolerance and latency choice](#loss-tolerance-and-latency-choice).

Data loss is the share of lost data packets. A data packet is a WireGuard packet that MUP forwards. The client and the server both count the data packets of each path. They compare the two counts, so the data loss needs no extra traffic. It shows the loss of the real traffic, and each direction has its own value.

The data loss has two windows, 10 seconds and 60 seconds. If a path carries fewer than 50 packets in a window, it has no data loss value for that window.

Probe loss is the share of unanswered control frames. The client sends one control frame on each ingress path every 2 seconds. The server sends one on each egress path every 2 seconds. The probe loss uses a window of 60 seconds. It is the only loss value of a standby path. The sender of the control frames has this value. So a client shows the probe loss of its ingress paths, and a server shows the probe loss of the egress paths.

The average RTT and the jitter use a window of 60 seconds. Jitter is the mean change between neighboring RTT samples.

A group without separate egress paths gets an ingress loss, which is the loss of the packets that the client sends. It gets no loss for its replies. The server sends each reply on the path of the latest packet, not on a path of its own.

### Paths table

The LOSS column appears in `mupctl status` and `mupctl get paths`, after RTT. If the path has a data loss value, the column shows it. Otherwise, the column shows the probe loss. If the path has neither value, the column shows `-`. Each value has one decimal place and a percent sign, for example `0.0%` or `12.5%`.

With `-o wide`, the paths table adds these columns:

| Column | Meaning |
| --- | --- |
| AVG RTT | The average RTT over 60 seconds. |
| JITTER | The jitter over 60 seconds. |
| DATA LOSS | The data loss over 10 seconds and over 60 seconds, as `10s/60s`, for example `0.4%/0.2%`. |
| PROBE LOSS | The probe loss. |
| BW | The bandwidth limit of the path, for example `10.0Mbit` or `10.0Mbit/member`. `-` means no limit. See [Bandwidth limit](#bandwidth-limit). |
| RATE | The data rate over the last 10 seconds, in bits per second, for example `850kbit` or `12.4Mbit`. `-` means zero. |

On a server, `mupctl get clients -o wide` adds the loss and the average RTT to each entry of the EGRESS LIST. If the path has them, the entry ends with them, for example `loss 0.3% rtt 15.2ms`. An entry with a limit shows `bw 10.0Mbit`, or `bw 10.0Mbit/member`, after the address part.

### Members

`mupctl get members` lists the pool members. On a client, the list covers each ingress path that has a `via`. A path with one `via` has one member. On a server, it lists the members of each egress path of each client, and it adds the CLIENT column.

| Column | Meaning |
| --- | --- |
| CLIENT | The advertised IP of the client. Only on a server. |
| PATH | The path, as `ingress 4` or `egress 2`. |
| SERVER | The name of the group. |
| MEMBER | The address of the pool member. |
| STATE | `healthy` or `unhealthy`. |
| RTT | The average RTT of the member. |
| JITTER | The jitter of the member. |
| LOSS | The probe loss of the member. |

### Versions

The data loss and the probe loss of an ingress path need a client and a server of v0.5.3 or later. The data loss of an egress path needs the same versions. With an older peer, these fields show `-`, and nothing else changes. A bridge needs no update.

## Loss tolerance and latency choice

The keys `tolerance` and `prefer` let a group act on the measured loss and RTT of its paths. Both are optional. Without them, every path choice works as before.

### Loss tolerance

`tolerance: 5%` sets the loss tolerance of a group. A path whose loss is above the tolerance is degraded. A usable path is healthy and not degraded. A degraded path stays healthy, but it carries no data while another path of its group is usable.

The loss of a path is its data loss over the last 10 seconds. A path with no data loss value uses its probe loss instead. Data loss takes priority because a network limit can drop only the data of a busy path, so probes pass and the path looks clean.

If every path of a group is above the tolerance, the group chooses from all its healthy paths. So the loss tolerance never stops a group. Without `tolerance`, no path is degraded.

### Recovery

When a degraded path stays degraded for its hold time, and its loss is at most half the tolerance, the path recovers. The hold time is the wait before recovery. It starts at 30 seconds.

A strike is a repeat degradation. It happens within 10 minutes after the last recovery. Each strike doubles the hold time, up to 10 minutes. A path that does not degrade for 10 minutes after its last recovery starts again at 30 seconds.

### Latency choice

`prefer: latency` works only in the failover mode. With it, the group uses the usable path with the lowest average RTT, not the first path in the list. The default, `prefer: order`, keeps the choice by priority.

A better path has an RTT lower by more than 10 percent of the current RTT. It must also be lower by more than 2 milliseconds. When a better path stays the best candidate for 10 seconds without a break, the group moves to it. A path that fails is replaced at once.

### Pool members

A pool member with a probe loss above the tolerance leaves the pool. It returns under the same recovery rules, with its probe loss as the only loss value. When every healthy member of a path is above the tolerance, all healthy members stay in the pool.

### Who decides

The client decides for the ingress paths. A group without separate directions uses its own keys for its ingress paths. The server decides for the egress paths. The client sends the two keys of the egress block to the server with each egress registration.

### Example

```yaml
client:
  advertise: 192.0.2.10
  servers:
    - server: alpha
      listen: 51820
      ingress:
        mode: failover
        tolerance: 5%
        prefer: latency
        routes:
          - 203.0.113.5:5000-5099/udp
          - 203.0.113.5:5100/icmp
      egress:
        mode: failover
        tolerance: 2%
        prefer: latency
        routes:
          - 203.0.113.5:5200/udp
          - 203.0.113.6:5300/udp
```

The client applies the 5% limit and the latency choice to the ingress paths. The server applies the 2% limit and the latency choice to the egress paths, from the keys that the client sends.

### What mupctl shows

- `mupctl status` and `mupctl paths` show `degraded` in the STATE column of a degraded path. An unhealthy path keeps the state `unhealthy`.
- The groups table of `mupctl status` and `mupctl groups` shows the values in brackets after the mode, for example `failover (latency, tolerance 5%)`. A group without these values shows only its mode.
- `mupctl members` shows `degraded` in the STATE column of a degraded member.
- On a server, `mupctl get clients -o wide` shows the values next to the egress mode. In the EGRESS LIST, the active egress path has a `*` in front. A degraded egress path has the word `degraded` after it.

### Versions of the settings

Both keys need a client of v0.5.4. The loss tolerance of the ingress paths also needs a server of v0.5.3 or later, because the loss comes from the counts of the server. The keys of the egress block need a server of v0.5.4. An older server keeps the egress paths and ignores the keys. A bridge needs no update.

## Logs

The daemon does not log counters. With a [control port](#control-port), the daemon keeps its log lines in memory, and `mupctl logs` prints them. Use `mupctl status` or `mupctl drops` to read them, and `mupctl reset drops` to set them to zero. The daemon logs an event for an empty pool of tokens or ports. It also logs an event for a forward route entry that disagrees with its reverse entry. Each of these reasons logs at most 10 events per minute. The logs never contain payloads or peer addresses.

The [drop reason table](PROTOCOL.md#drop-reasons) explains each counter.

## Restart and removal

If you restart MUP, keep the pin directory. The new process reuses the pinned maps and replaces the programs in the pinned TCX links, so forwarding does not stop.

The TCX links stay attached after the process stops, and they keep forwarding with the last state. To remove MUP from a host, do these steps:

1. Stop the process.
2. Delete the pin directory of the role, `/sys/fs/bpf/mup/client` or `/sys/fs/bpf/mup/server`:

   ```sh
   sudo rm -r /sys/fs/bpf/mup/client
   ```

If a new version of MUP changes a map layout, the load fails with the old pins. Delete the pin directory before you start the new version.

## Build

The Go package embeds the generated BPF objects:

```sh
go generate ./dataplane
go test ./...
go build ./cmd/mup
go build ./cmd/mupctl
```

Generation requires clang/LLVM. A build from a checkout that already has the generated objects does not.

The diagrams come from one Python script that uses only the standard library. To change a diagram, edit the script and render the SVG files again:

```sh
python3 .docs/render_diagrams.py
```

## Linux qualification

Run the privileged verifier and namespace tests on the deployment kernel before production use:

```sh
sudo -E go test ./dataplane -count=1 -v
sudo -E env MUP_PRIVILEGED_TESTS=1 go test ./integration -count=1 -v
```

The dataplane tests load both programs into the kernel. `TestVerifierComplexity` logs how many instructions the verifier processed for each program, and the kernel limit is one million.

The integration tests create disposable network namespaces and private bpffs mounts. They do not touch the interfaces or the pins of the host. They cover these cases:

- UDP and ICMP round trips in the direct and reflected modes.
- Two groups that lead to two WireGuard targets.
- The repeater, failover, and balancer modes, and a failover after a server stops.
- A target on the server host, on the loopback address and on another address.
- The limit of routes for one source IP.
- A normal ping with the server port as its identifier.
- Separate ingress and egress paths: a failover of the egress paths only, and an egress repeater.
- A bridge for the ingress and for a reflected egress, with a server that cannot spoof, and the failure and return of the bridge.

These tests pass on Linux 6.8 (Ubuntu 24.04) and on Linux 6.12 (Debian 13). To run them with a daemon that you built before, set `MUP_BINARY` to its path. To measure real PPS, bandwidth, drops, and CPU, use the namespace topology with the production NICs.

macOS can compile the Linux code, but it cannot load the programs or run the privileged tests.

## Security

MUP has no authentication of its own. A host can spoof the source address of a registered client. That host can then register paths for the client, change its return mode, and drop or misroute its traffic. That host cannot read or forge WireGuard payloads, because WireGuard authenticates them end to end. Use MUP only on networks where you control the hosts and the routing.

The [control port](#control-port) is the exception. It authenticates and encrypts each command with keys, and it replies only to the one public key of the daemon.

## Limits

- IPv4 only, with no IPv4 options and no fragments.
- Up to 8 paths, up to 8 egress paths, and up to 4095 peers per client, shared by all of its groups. The bridges of a direction count as its paths.
- Up to 8 groups per client. A group needs a `listen`, a router entry, or both.
- Up to 32 router keys per client, over all router entries. A server or a router bridge can have several keys.
- Up to 8 entries per bridge. The port ranges of the entries must not overlap.
- A reply on an egress bridge is 20 bytes larger between the server and the bridge. At a path MTU of 1500, it needs a WireGuard MTU of 1420 or less.
- Up to 1024 peers from one source IP on a client.
- Up to 41000 routes per server, and up to 4096 registered clients.
- Up to 4096 server ports in one range. The server opens one UDP socket for each port, so no other program can use a port of the range. A packet to a port of the range from a registered path must be valid MUP traffic, or the server drops it. Every other UDP packet to these ports goes on to the kernel, for example the replies of a NAT flow on such a port.
- A UDP packet with a checksum of zero gets a computed checksum. Some NAT devices write zero where RFC 768 requires 0xffff. If such a packet has a payload longer than 9216 bytes, MUP drops it.
- The target can be on the server host, on `127.0.0.1` or on another address of the host. On a UDP path, the network device then completes the checksum of each reply. On an ICMP path, MUP computes the checksum itself, because some devices, for example vmxnet3, do not complete it for ICMP. A device that completes it can still change the Echo sequence field, so these replies have no fixed sequence.
- On an ICMP route with `via`, the server reaches the `via` host only through the interface that faces the client.
- A path with a source range needs a server of v0.5.1 or later, except a UDP ingress path. A client behind NAT cannot use a source range.
- An ICMP packet from a local socket with a partial checksum cannot carry the path tag. On a path with a range, it keeps the fixed identifier.
- A client binds a UDP control socket to its advertised IP and each listen port, and to the router port. If another program holds that port, the client does not start.
- MUP attaches only to the interfaces that are ingress at start. After you add an interface, restart MUP.
- MUP supports only interfaces with an Ethernet header, and the loopback interface. A path over a PPP, tun, WireGuard, or raw-IP modem interface fails at start.
