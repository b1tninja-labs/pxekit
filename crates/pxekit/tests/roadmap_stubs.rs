//! Stubs for ROADMAP.md rows. Each stays `#[ignore]` with its row id until the row is built.
//! A built row's stub becomes a comment line here and ROADMAP.md names the real test in the owning crate.

#[test]
#[ignore = "src.recheck: not built; see ROADMAP.md"]
fn src_recheck() {}

#[test]
#[ignore = "src.intel-pxe: not built; see ROADMAP.md"]
fn src_intel_pxe() {}

// src.iana: built; the real tests are named in ROADMAP.md.

// dhcp4.header: built; the real tests are named in ROADMAP.md.

#[test]
#[ignore = "dhcp4.options.codec: not built; see ROADMAP.md"]
fn dhcp4_options_codec() {}

// dhcp4.options.overload: built; the real tests are named in ROADMAP.md.

// dhcp4.options.long: built; the real tests are named in ROADMAP.md.

// dhcp4.msgtype: built; the real tests are named in ROADMAP.md.

#[test]
#[ignore = "dhcp4.options.core: not built; see ROADMAP.md"]
fn dhcp4_options_core() {}

#[test]
#[ignore = "dhcp4.clientid: not built; see ROADMAP.md"]
fn dhcp4_clientid() {}

#[test]
#[ignore = "dhcp4.bootp: not built; see ROADMAP.md"]
fn dhcp4_bootp() {}

// dhcp4.server.fsm: built; the real tests are named in ROADMAP.md.

// dhcp4.reply.addressing: built; the real tests are named in ROADMAP.md.

#[test]
#[ignore = "dhcp4.relay: not built; see ROADMAP.md"]
fn dhcp4_relay() {}

// dhcp4.boot-fields: built; the real tests are named in ROADMAP.md.

#[test]
#[ignore = "pxe.classify: not built; see ROADMAP.md"]
fn pxe_classify() {}

// pxe.opt60: built; the real tests are named in ROADMAP.md.

// pxe.opt93: built; the real tests are named in ROADMAP.md.

// pxe.opt94: built; the real tests are named in ROADMAP.md.

// pxe.opt97: built; the real tests are named in ROADMAP.md.

// pxe.opt128-135: built; the real tests are named in ROADMAP.md.

// pxe.opt43.codec: built; the real tests are named in ROADMAP.md.

// pxe.opt43.discovery: built; the real tests are named in ROADMAP.md.

// pxe.proxy.offer: built; the real tests are named in ROADMAP.md.

// pxe.proxy.port4011: built; the real tests are named in ROADMAP.md.

#[test]
#[ignore = "pxe.arch-table: not built; see ROADMAP.md"]
fn pxe_arch_table() {}

#[test]
#[ignore = "pxe.offer.compose: not built; see ROADMAP.md"]
fn pxe_offer_compose() {}

// httpboot.opt60: built; the real tests are named in ROADMAP.md.

#[test]
#[ignore = "httpboot.arch: not built; see ROADMAP.md"]
fn httpboot_arch() {}

#[test]
#[ignore = "httpboot.uri: not built; see ROADMAP.md"]
fn httpboot_uri() {}

#[test]
#[ignore = "httpboot.options: not built; see ROADMAP.md"]
fn httpboot_options() {}

#[test]
#[ignore = "http.request-line: not built; see ROADMAP.md"]
fn http_request_line() {}

#[test]
#[ignore = "http.fields: not built; see ROADMAP.md"]
fn http_fields() {}

#[test]
#[ignore = "http.get-head: not built; see ROADMAP.md"]
fn http_get_head() {}

#[test]
#[ignore = "http.length: not built; see ROADMAP.md"]
fn http_length() {}

#[test]
#[ignore = "http.range: not built; see ROADMAP.md"]
fn http_range() {}

#[test]
#[ignore = "http.keepalive: not built; see ROADMAP.md"]
fn http_keepalive() {}

#[test]
#[ignore = "http.status: not built; see ROADMAP.md"]
fn http_status() {}

#[test]
#[ignore = "http.target.map: not built; see ROADMAP.md"]
fn http_target_map() {}

#[test]
#[ignore = "http.tls.refused: not built; see ROADMAP.md"]
fn http_tls_refused() {}

// dhcp6.message: built; the real tests are named in ROADMAP.md.

#[test]
#[ignore = "dhcp6.relay: not built; see ROADMAP.md"]
fn dhcp6_relay() {}

#[test]
#[ignore = "dhcp6.duid: not built; see ROADMAP.md"]
fn dhcp6_duid() {}

#[test]
#[ignore = "dhcp6.exchange: not built; see ROADMAP.md"]
fn dhcp6_exchange() {}

#[test]
#[ignore = "dhcp6.oro: not built; see ROADMAP.md"]
fn dhcp6_oro() {}

#[test]
#[ignore = "dhcp6.vendor-class: not built; see ROADMAP.md"]
fn dhcp6_vendor_class() {}

#[test]
#[ignore = "dhcp6.bootfile-url: not built; see ROADMAP.md"]
fn dhcp6_bootfile_url() {}

// dhcp6.bootfile-param: built; the real tests are named in ROADMAP.md.

// dhcp6.client-arch: built; the real tests are named in ROADMAP.md.

#[test]
#[ignore = "dhcp6.proxy: not built; see ROADMAP.md"]
fn dhcp6_proxy() {}

// tftp.packets: built; the real tests are named in ROADMAP.md.

// tftp.read: built; the real tests are named in ROADMAP.md.

// tftp.tid: built; the real tests are named in ROADMAP.md.

// tftp.wrq.refused: built; the real tests are named in ROADMAP.md.

#[test]
#[ignore = "tftp.modes: not built; see ROADMAP.md"]
fn tftp_modes() {}

// tftp.options: built; the real tests are named in ROADMAP.md.

// tftp.blksize: built; the real tests are named in ROADMAP.md.

// tftp.timeout-tsize: built; the real tests are named in ROADMAP.md.

// tftp.windowsize: built; the real tests are named in ROADMAP.md.

#[test]
#[ignore = "tftp.rollover: not built; see ROADMAP.md"]
fn tftp_rollover() {}

#[test]
#[ignore = "tftp.firmware-quirks: not built; see ROADMAP.md"]
fn tftp_firmware_quirks() {}

#[test]
#[ignore = "boot.hostile.truncate: not built; see ROADMAP.md"]
fn boot_hostile_truncate() {}

#[test]
#[ignore = "boot.hostile.alloc: not built; see ROADMAP.md"]
fn boot_hostile_alloc() {}

#[test]
#[ignore = "boot.hostile.noio: not built; see ROADMAP.md"]
fn boot_hostile_noio() {}

#[test]
#[ignore = "boot.hostile.fuzz: not built; see ROADMAP.md"]
fn boot_hostile_fuzz() {}

#[test]
#[ignore = "boot.hostile.amplify: not built; see ROADMAP.md"]
fn boot_hostile_amplify() {}

#[test]
#[ignore = "hv.fixtures: not built; see ROADMAP.md"]
fn hv_fixtures() {}

#[test]
#[ignore = "hv.arch-observed: not built; see ROADMAP.md"]
fn hv_arch_observed() {}

#[test]
#[ignore = "hv.gen1.legacy: not built; see ROADMAP.md"]
fn hv_gen1_legacy() {}

#[test]
#[ignore = "hv.gen2.pxe: not built; see ROADMAP.md"]
fn hv_gen2_pxe() {}

#[test]
#[ignore = "hv.gen2.http: not built; see ROADMAP.md"]
fn hv_gen2_http() {}

#[test]
#[ignore = "hv.bootorder: not built; see ROADMAP.md"]
fn hv_bootorder() {}

#[test]
#[ignore = "hv.nbp: not built; see ROADMAP.md"]
fn hv_nbp() {}

#[test]
#[ignore = "srv.bind: not built; see ROADMAP.md"]
fn srv_bind() {}

#[test]
#[ignore = "srv.dhcp.guard: not built; see ROADMAP.md"]
fn srv_dhcp_guard() {}

#[test]
#[ignore = "srv.ports: not built; see ROADMAP.md"]
fn srv_ports() {}

#[test]
#[ignore = "srv.sandbox: not built; see ROADMAP.md"]
fn srv_sandbox() {}

#[test]
#[ignore = "srv.config: not built; see ROADMAP.md"]
fn srv_config() {}

#[test]
#[ignore = "srv.log: not built; see ROADMAP.md"]
fn srv_log() {}

#[test]
#[ignore = "srv.limits: not built; see ROADMAP.md"]
fn srv_limits() {}

#[test]
#[ignore = "srv.transport: not built; see ROADMAP.md"]
fn srv_transport() {}

#[test]
#[ignore = "srv.simclient: not built; see ROADMAP.md"]
fn srv_simclient() {}

#[test]
#[ignore = "srv.shutdown: not built; see ROADMAP.md"]
fn srv_shutdown() {}
