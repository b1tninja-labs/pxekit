# DHCPv6 boot options in pxeserve

Status: built and loopback-tested on `[::1]`; not run against Hyper-V or any real IPv6 client. Multicast (`interface`) is tested only on loopback (Windows) and on local or virtual interfaces (Linux).

## What it does

For each specific IPv6 address in `bind`, `pxeserve` binds UDP `ports.dhcp6` (default 547) and runs
`pxekit_dhcp::v6::Server` behind it (stateless: Information-request gets a Reply, Solicit an
Advertise, Request a Reply, boot options only, no addresses). It is the boot-options reply
only; there is no proxy DHCPv6 (owner decision D3).

- The Boot File URL (option 59) is chosen by the client architecture option: the configured
  `[http_boot]` URL for that architecture, else `tftp://[<bound address>]/<boot file>` from `[arch]`.
  Where both exist for one architecture the HTTP URL wins, because the core cannot see the vendor class.
- The server DUID is DUID-EN with enterprise number 32473 (documentation, RFC 5612) and the bind
  address as identifier.
- Replies go to the source address at client port 546 (`ServerOptions::dhcp6_client_port`).
- Dropped and logged (`proto=dhcp6`): multicast or unspecified source, port 0, rate limited,
  datagram over 1500 octets, malformed, anything the core refuses (Client Identifier over 130
  octets, `IA_NA` in an Information-request, wrong Server Identifier, wrong message type).
- A reply over `max(4 x request, 512)` octets is refused and logged.
- A wildcard bind gets no DHCPv6 responder (the URL needs a concrete address).

## Gaps

- **Multicast needs `interface`.** Real clients send to `ff02::1:2` (RFC 9915 sections 5 and 7.1).
  With `interface = <ifIndex>` (or `--interface`) each responder joins that group on the index
  with `UdpSocket::join_multicast_v6`; without it nothing is joined, only unicast is heard and a
  startup note says so. Reception on a Hyper-V switch is unverified.
- **Linux does not deliver the group to a socket bound to a unicast address** (Windows does), so
  other than on Windows a second socket is bound to `ff02::1:2` on the interface. It only receives;
  replies leave by the unicast socket, after the same source checks and from the same rate buckets.
  There is one per port: with several IPv6 `bind` addresses, the first that is neither link-local
  nor loopback answers the group (else the first link-local one), and a startup note names it. A
  program already holding the port on `::` or on the group stops the start. Tested on Linux across
  a veth pair and on a host's own interface; macOS and the BSDs are untried.
- Link-local binds (`fe80::`) are accepted when `interface` is set, and are bound with the index as
  scope id; without it the configuration is refused naming `interface`. The generated
  `tftp://[fe80::...]` boot URL has no zone, so clients cannot use it: give `[http_boot]` URLs.
  See `docs/running.md` for how to find the index.
- `--dhcp6-port` or `[ports] dhcp6` in the config file sets the port. The `config` and `ready` JSON lines report it as `ports.dhcp6` (`null` in `ready` when nothing is bound), and `ready` lists the sockets under `bound.dhcp6`.
- Real Hyper-V Generation 2 IPv6 PXE behaviour is unverified (see `docs/research/hyperv-network-boot.md`).
