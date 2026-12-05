# DHCPv6 boot options in pxeserve

Status: built and loopback-tested on `[::1]`; not run against Hyper-V or any real IPv6 client.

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

- **No multicast.** Real clients send to `ff02::1:2`. `UdpSocket::join_multicast_v6` needs an
  interface index and the configuration names addresses only, so no group is joined and only
  unicast datagrams are heard. A startup note says so. Serving real clients needs an interface
  setting (a later change).
- Link-local binds (`fe80::`) need a scope id that `bind` cannot express; use a global or ULA address.
- No `--dhcp6-port` command-line flag (`cli.rs` was out of scope); set `[ports] dhcp6` in the config file.
- Real Hyper-V Generation 2 IPv6 PXE behaviour is unverified (see `docs/research/hyperv-network-boot.md`).
