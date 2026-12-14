//! Tests for the PXE-layer ROADMAP rows `pxe.classify`, `pxe.offer.compose`, `httpboot.arch`,
//! `httpboot.uri`, `httpboot.options`, `dhcp4.clientid`, `dhcp6.vendor-class` and `dhcp6.bootfile-url`.
#![allow(clippy::many_single_char_names, clippy::assert_is_empty)]

mod common;

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddrV6};

use common::*;
use pxekit_dhcp::classify::{Class, classify};
use pxekit_dhcp::pxe::{Arch, PxeVendorOptions, discovery};
use pxekit_dhcp::uri::BootUri;
use pxekit_dhcp::v4::{
    ArchRule, BootTable, MenuConfig, MessageType, Mode, NameInfo, ProxyConfig, Server,
    ServerConfig, code,
};

fn table(url: &str) -> BootTable {
    BootTable {
        ipxe: None,
        rules: vec![ArchRule {
            archs: vec![Arch(16), Arch::EFI_X86_64],
            tftp_file: Some("snp.efi".into()),
            http_url: Some(url.into()),
            boot_server: None,
        }],
    }
}

fn server_with(mode: Mode, url: &str) -> Result<Server, pxekit_dhcp::ConfigError> {
    Server::new(ServerConfig {
        server_ip: SERVER_IP,
        next_server: SERVER_IP,
        mode,
        boot: table(url),
        max_reply_len: 1472,
    })
}

fn http_discover(n: u8) -> pxekit_dhcp::v4::Message {
    let mut d = client(MessageType::Discover, n);
    as_boot_client(&mut d, "HTTPClient", 16);
    d
}

// ------------------------------------------------------------ pxe.classify

#[test]
fn server_answers_only_what_classify_calls_a_boot_client() {
    // The server and `classify` agree on who is a boot client: every value `classify` calls NotPxe gets
    // no proxy answer, every PXEClient or HTTPClient string gets one when a target exists.
    let mut s = proxy_server(ProxyConfig {
        answer_http: true,
        menu: None,
    });
    for class in [
        &b"PXEClient:Arch:00007:UNDI:003016"[..],
        b"PXEClient",
        b"HTTPClient:Arch:00016:UNDI:003000",
        b"HTTPClient",
        b"MSFT 5.0",
        b"pxeclient",
        b"PXEClient2",
        b"",
        b"\xff",
    ] {
        let mut d = client(MessageType::Discover, 1);
        d.options.set(code::VENDOR_CLASS, class);
        d.options.set(code::CLIENT_ARCH, [0, 7]);
        let c = classify(Some(class), Some(&[0, 7]));
        let answered = !send(&mut s, &d).is_empty();
        assert_eq!(answered, c.class != Class::NotPxe, "{class:?}");
    }
}

#[test]
fn reply_family_follows_the_announced_class_even_when_option_93_disagrees() {
    // `classify` lets option 93 win; the reply still speaks the class the client announced.
    let mut s = full_server(100, 110);
    let mut d = client(MessageType::Discover, 1);
    as_boot_client(&mut d, "HTTPClient", 7);
    let c = classify(
        d.options.get(code::VENDOR_CLASS),
        d.options.get(code::CLIENT_ARCH),
    );
    assert_eq!(c.class, Class::Efi);
    assert!(!c.disagreements.is_empty());
    let (_, o) = only(send(&mut s, &d));
    assert_eq!(text(&o, code::VENDOR_CLASS).as_deref(), Some("HTTPClient"));
}

// ------------------------------------------------------- pxe.offer.compose

fn offer_via_handle(s: &mut Server, d: &pxekit_dhcp::v4::Message) -> pxekit_dhcp::v4::Message {
    only(send(s, d)).1
}

#[test]
fn compose_offer_is_what_both_modes_send() {
    let mut full = full_server(100, 110);
    let d = pxe_client(MessageType::Discover, 1, 7);
    let sent = offer_via_handle(&mut full, &d);
    let composed = full.compose_offer(&d, Some(sent.yiaddr)).unwrap();
    assert_eq!(composed.options, sent.options);
    assert_eq!(composed.yiaddr, sent.yiaddr);
    assert_eq!(composed.siaddr, sent.siaddr);
    assert_eq!(composed.file, sent.file);

    let mut proxy = proxy_server(ProxyConfig::default());
    let sent = offer_via_handle(&mut proxy, &d);
    let composed = proxy.compose_offer(&d, None).unwrap();
    assert_eq!(composed.options, sent.options);
    assert_eq!(composed.file, sent.file);
}

#[test]
fn compose_full_offer_echoes_93_94_97_and_class() {
    // RFC 4578 2.1 to 2.3: 93, 94 and 97 "MUST be present in all DHCP and PXE packets sent by
    // PXE-compliant clients and servers".
    let s = full_server(100, 110);
    let d = pxe_client(MessageType::Discover, 1, 7);
    let o = s
        .compose_offer(&d, Some(Ipv4Addr::new(192, 168, 1, 100)))
        .unwrap();
    assert_eq!(o.message_type(), Some(MessageType::Offer));
    assert_eq!(o.yiaddr, Ipv4Addr::new(192, 168, 1, 100));
    assert_eq!(text(&o, code::VENDOR_CLASS).as_deref(), Some("PXEClient"));
    for c in [code::CLIENT_ARCH, code::CLIENT_NDI, code::CLIENT_UUID] {
        assert_eq!(o.options.get(c), d.options.get(c), "option {c}");
    }
    assert_eq!(text(&o, code::BOOTFILE_NAME).as_deref(), Some("snp.efi"));
    assert_eq!(o.siaddr, SERVER_IP);
    assert_eq!(o.xid, d.xid);
    assert_eq!(o.chaddr, d.chaddr);
}

#[test]
fn compose_does_not_invent_options_the_client_did_not_send() {
    let s = full_server(100, 110);
    let mut d = client(MessageType::Discover, 1);
    d.options.set(code::VENDOR_CLASS, "PXEClient");
    d.options.set(code::CLIENT_ARCH, [0, 7]);
    let o = s
        .compose_offer(&d, Some(Ipv4Addr::new(192, 168, 1, 100)))
        .unwrap();
    assert_eq!(o.options.get(code::CLIENT_ARCH), Some(&[0u8, 7][..]));
    assert!(!o.options.contains(code::CLIENT_NDI));
    assert!(!o.options.contains(code::CLIENT_UUID));
    assert!(!o.options.contains(code::CLIENT_ID));
}

#[test]
fn compose_for_a_plain_client_is_a_plain_offer() {
    let s = full_server(100, 110);
    let d = client(MessageType::Discover, 1);
    let o = s
        .compose_offer(&d, Some(Ipv4Addr::new(192, 168, 1, 100)))
        .unwrap();
    for c in [
        code::VENDOR_CLASS,
        code::CLIENT_ARCH,
        code::BOOTFILE_NAME,
        code::TFTP_SERVER_NAME,
        code::VENDOR_SPECIFIC,
    ] {
        assert!(!o.options.contains(c), "option {c}");
    }
    assert_eq!(o.siaddr, Ipv4Addr::UNSPECIFIED);
    assert!(o.file.is_empty());
    assert!(o.options.contains(code::LEASE_TIME));
}

#[test]
fn compose_needs_the_address_in_full_mode_and_refuses_one_in_proxy_mode() {
    let d = pxe_client(MessageType::Discover, 1, 7);
    assert!(full_server(100, 110).compose_offer(&d, None).is_none());
    // A proxy never offers an address (Intel PXE 2.1 2.2.3, Table 2-3).
    let p = proxy_server(ProxyConfig::default());
    assert!(
        p.compose_offer(&d, Some(Ipv4Addr::new(192, 168, 1, 100)))
            .is_none()
    );
    let o = p.compose_offer(&d, None).unwrap();
    assert_eq!(o.yiaddr, Ipv4Addr::UNSPECIFIED);
    assert_eq!(text(&o, code::VENDOR_CLASS).as_deref(), Some("PXEClient"));
    // No target for the architecture, no offer.
    let d = pxe_client(MessageType::Discover, 1, 11);
    assert!(p.compose_offer(&d, None).is_none());
    // Not a boot client, no offer.
    assert!(
        p.compose_offer(&client(MessageType::Discover, 1), None)
            .is_none()
    );
}

#[test]
fn compose_proxy_menu_offer_carries_option_43_with_the_required_sub_options() {
    // Intel PXE 2.1 Table 2-3: an offer carries option 43 with the discovery control, boot servers,
    // boot menu and menu prompt sub-options.
    let p = proxy_server(ProxyConfig {
        answer_http: false,
        menu: Some(MenuConfig {
            boot_server_type: 5,
            menu_text: "Lab".into(),
            prompt: "Press F8".into(),
            timeout: 3,
        }),
    });
    let d = pxe_client(MessageType::Discover, 1, 7);
    let o = p.compose_offer(&d, None).unwrap();
    let v = PxeVendorOptions::decode(o.options.get(code::VENDOR_SPECIFIC).unwrap()).unwrap();
    assert_eq!(v.boot_servers.len(), 1);
    assert_eq!(v.boot_servers[0].kind, 5);
    assert_eq!(v.boot_servers[0].addrs, vec![SERVER_IP]);
    assert_eq!(v.boot_menu[0].desc, b"Lab");
    assert_eq!(v.menu_prompt.unwrap().timeout, 3);
    assert_eq!(
        v.discovery_control,
        Some(discovery::NO_BROADCAST | discovery::NO_MULTICAST | discovery::ONLY_LISTED_SERVERS)
    );
    assert!(v.boot_item.is_none());
    // The menu offer names no boot file: the ACK on 4011 does.
    assert!(!o.options.contains(code::BOOTFILE_NAME));
    assert!(o.file.is_empty());
    for c in [code::CLIENT_ARCH, code::CLIENT_NDI, code::CLIENT_UUID] {
        assert_eq!(o.options.get(c), d.options.get(c), "option {c}");
    }
}

#[test]
fn compose_http_client_offer_has_url_and_no_pxe_vendor_options() {
    let p = proxy_server(ProxyConfig {
        answer_http: true,
        menu: Some(MenuConfig {
            boot_server_type: 5,
            menu_text: "Lab".into(),
            prompt: "x".into(),
            timeout: 3,
        }),
    });
    let o = p.compose_offer(&http_discover(1), None).unwrap();
    assert_eq!(text(&o, code::VENDOR_CLASS).as_deref(), Some("HTTPClient"));
    assert_eq!(
        text(&o, code::BOOTFILE_NAME).as_deref(),
        Some("http://192.168.1.1/boot/x64http.efi")
    );
    assert!(!o.options.contains(code::VENDOR_SPECIFIC));
    assert_eq!(o.siaddr, Ipv4Addr::UNSPECIFIED);
    // answer_http off: no offer.
    let p = proxy_server(ProxyConfig::default());
    assert!(p.compose_offer(&http_discover(1), None).is_none());
}

// ----------------------------------------------------------- dhcp4.clientid

fn legacy_id(n: u8) -> Vec<u8> {
    // RFC 2132 9.14: a hardware type and a hardware address.
    let mut v = vec![1];
    v.extend_from_slice(&mac(n));
    v
}

fn node_id(iaid: u32, duid: &[u8]) -> Vec<u8> {
    // RFC 4361 6.1: type 255, the IAID, then the DUID filling the rest.
    let mut v = vec![255];
    v.extend_from_slice(&iaid.to_be_bytes());
    v.extend_from_slice(duid);
    v
}

fn with_id(mut m: pxekit_dhcp::v4::Message, id: &[u8]) -> pxekit_dhcp::v4::Message {
    m.options.set(code::CLIENT_ID, id);
    m
}

#[test]
fn client_identifier_comes_back_unaltered_in_offer_ack_and_nak() {
    // RFC 6842 3: "MUST return the 'client identifier' option, unaltered, in its response message", in
    // DHCPOFFER, DHCPACK and DHCPNAK, for both identifier forms.
    for id in [
        legacy_id(1),
        node_id(7, &[0, 3, 0, 1, 2, 3, 4, 5, 6, 7]),
        vec![0, b'h', b'o', b's', b't'],
    ] {
        let mut s = full_server(100, 110);
        let (_, o) = only(send(
            &mut s,
            &with_id(client(MessageType::Discover, 1), &id),
        ));
        assert_eq!(o.options.get(code::CLIENT_ID), Some(&id[..]), "offer");
        let mut r = with_id(client(MessageType::Request, 1), &id);
        r.options.set_ipv4(code::SERVER_ID, SERVER_IP);
        r.options.set_ipv4(code::REQUESTED_IP, o.yiaddr);
        let (_, a) = only(send(&mut s, &r));
        assert_eq!(a.message_type(), Some(MessageType::Ack));
        assert_eq!(a.options.get(code::CLIENT_ID), Some(&id[..]), "ack");
        let mut r = with_id(client(MessageType::Request, 1), &id);
        r.options.set_ipv4(code::SERVER_ID, SERVER_IP);
        r.options
            .set_ipv4(code::REQUESTED_IP, Ipv4Addr::new(192, 168, 1, 109));
        let (_, n) = only(send(&mut s, &r));
        assert_eq!(n.message_type(), Some(MessageType::Nak));
        assert_eq!(n.options.get(code::CLIENT_ID), Some(&id[..]), "nak");
    }
}

#[test]
fn client_identifier_is_never_added() {
    // RFC 6842 3: "MUST NOT" when the client did not send one.
    let mut s = full_server(100, 110);
    let (_, o) = only(send(&mut s, &client(MessageType::Discover, 1)));
    assert!(!o.options.contains(code::CLIENT_ID));
    let (_, a) = only(send(&mut s, &{
        let mut r = client(MessageType::Request, 1);
        r.options.set_ipv4(code::SERVER_ID, SERVER_IP);
        r.options.set_ipv4(code::REQUESTED_IP, o.yiaddr);
        r
    }));
    assert!(!a.options.contains(code::CLIENT_ID));
    // A PXE client that sends the UUID in option 97 only still gets no option 61.
    let mut s = full_server(100, 110);
    let (_, o) = only(send(&mut s, &pxe_client(MessageType::Discover, 2, 7)));
    assert!(o.options.contains(code::CLIENT_UUID));
    assert!(!o.options.contains(code::CLIENT_ID));
}

#[test]
fn proxy_never_adds_a_client_identifier_the_client_did_not_send() {
    // Intel PXE 2.1 Table 2-5 lists "97 & 61" in the boot-server ACK, and RFC 6842 3 (later) says a
    // server MUST NOT add option 61. The ACK follows RFC 6842: it repeats what the client sent.
    let mut s = proxy_server(ProxyConfig::default());
    let src = std::net::SocketAddrV4::new(Ipv4Addr::new(192, 168, 1, 77), 4011);
    let req = pxe_client(MessageType::Request, 1, 7);
    let (_, a) = only(send_at(&mut s, &req, src, 4011, 0));
    assert!(a.options.contains(code::CLIENT_UUID));
    assert!(!a.options.contains(code::CLIENT_ID));
    let id = node_id(1, &[0, 4, 9, 9, 9, 9]);
    let (_, a) = only(send_at(&mut s, &with_id(req, &id), src, 4011, 0));
    assert_eq!(a.options.get(code::CLIENT_ID), Some(&id[..]));
    // And in the proxy's OFFER.
    let (_, o) = only(send(
        &mut s,
        &with_id(pxe_client(MessageType::Discover, 1, 7), &id),
    ));
    assert_eq!(o.options.get(code::CLIENT_ID), Some(&id[..]));
}

#[test]
fn both_identifier_forms_key_the_lease_and_the_hardware_address_does_not_override() {
    // RFC 4361 6.3: a server "MUST use the 'client identifier' option to identify the client if the
    // client sends it"; 6.4: chaddr identifies only a client that sends none.
    let mut s = full_server(100, 110);
    let node = node_id(1, &[0, 3, 0, 1, 2, 3, 4, 5, 6, 7]);
    let legacy = legacy_id(1);
    let addr_of = |s: &mut Server, mut m: pxekit_dhcp::v4::Message| {
        // Same chaddr for every request: only option 61 tells the clients apart.
        m.chaddr[..6].copy_from_slice(&mac(1));
        only(send(s, &m)).1.yiaddr
    };
    let addr_node = addr_of(&mut s, with_id(client(MessageType::Discover, 1), &node));
    let addr_legacy = addr_of(&mut s, with_id(client(MessageType::Discover, 1), &legacy));
    let addr_plain = addr_of(&mut s, client(MessageType::Discover, 1));
    assert_ne!(addr_node, addr_legacy);
    assert_ne!(addr_node, addr_plain);
    assert_ne!(addr_legacy, addr_plain);
    // The same identifier from another hardware address is the same client.
    let mut m = with_id(client(MessageType::Discover, 9), &node);
    m.chaddr[..6].copy_from_slice(&mac(9));
    assert_eq!(only(send(&mut s, &m)).1.yiaddr, addr_node);
}

#[test]
fn identifier_lengths_zero_one_and_255_are_handled() {
    // RFC 4361 6.5 deletes "its minimum length is 2" from RFC 2132 9.14, so a short identifier is not
    // malformed; an empty one has no identity to key on but must not break the server.
    for n in [0usize, 1, 2, 3, 100, 255] {
        let mut s = full_server(100, 110);
        let id: Vec<u8> = (0..n).map(|i| u8::try_from(i % 251).unwrap()).collect();
        let sent = send(&mut s, &with_id(client(MessageType::Discover, 1), &id));
        let Some(d) = sent.into_iter().next() else {
            // A 255-octet echo may not fit the 576 octets a client without option 57 allows.
            assert!(n > 100, "length {n} lost its reply");
            continue;
        };
        let o = pxekit_dhcp::v4::Message::decode(&d.payload).unwrap();
        assert_eq!(o.options.get(code::CLIENT_ID), Some(&id[..]), "length {n}");
    }
}

// ------------------------------------------------------------- httpboot.uri

#[test]
fn http_boot_urls_are_checked_when_the_server_is_built() {
    let good = [
        "http://192.168.1.1/boot/x64.efi",
        "http://192.168.1.1:8080/boot/x64.efi",
        "http://[2001:db8::1]/boot/x64.efi",
        "HTTP://192.168.1.1/x",
        "http://boot.lab/x",
    ];
    for u in good {
        assert!(
            server_with(Mode::Proxy(ProxyConfig::default()), u).is_ok(),
            "{u}"
        );
    }
    let bad = [
        "https://192.168.1.1/x",
        "tftp://192.168.1.1/x",
        "192.168.1.1/x",
        "/boot/x64.efi",
        "http:///x",
        "http://192.168.1.1/a b",
        "http://192.168.1.1:99999/x",
        "http://[2001:db8::1/x",
        "http://u@192.168.1.1/x",
        "http://192.168.1.1/x#frag",
        "http://192.168.1.1/\u{e9}",
        "",
    ];
    for u in bad {
        assert!(
            server_with(Mode::Proxy(ProxyConfig::default()), u).is_err(),
            "{u:?}"
        );
    }
    // The iPXE script URL is held to the same rule.
    let mut t = table("http://192.168.1.1/x");
    t.ipxe = Some(pxekit_dhcp::v4::IpxeScript {
        tftp_file: None,
        http_url: Some("https://192.168.1.1/chain.ipxe".into()),
    });
    assert!(
        Server::new(ServerConfig {
            server_ip: SERVER_IP,
            next_server: SERVER_IP,
            mode: Mode::Proxy(ProxyConfig::default()),
            boot: t,
            max_reply_len: 1472,
        })
        .is_err()
    );
}

#[test]
fn an_offered_url_is_the_configured_one_and_passes_the_grammar() {
    let url = "http://[2001:db8::1]:8080/boot/x64.efi";
    let mut s = server_with(
        Mode::Proxy(ProxyConfig {
            answer_http: true,
            menu: None,
        }),
        url,
    )
    .unwrap();
    let (_, o) = only(send(&mut s, &http_discover(1)));
    let got = text(&o, code::BOOTFILE_NAME).unwrap();
    assert_eq!(got, url);
    let u = BootUri::http_boot(&got).unwrap();
    assert!(u.require_ip_literal().is_ok());
    assert_eq!(u.port(), Some(8080));
}

#[test]
fn a_hostname_url_is_not_offered_while_no_name_server_is_configured() {
    // UEFI 2.11 24.7.4.1.1 and 24.7.5: a name server is needed only for a URI with a registered name.
    // The lab server runs no DNS, so without a configured one such a URI is not offered.
    for host in ["boot.lab", "01.2.3.4", "1.2.3"] {
        let url = format!("http://{host}/x");
        let pc = ProxyConfig {
            answer_http: true,
            menu: None,
        };
        let mut s = server_with(Mode::Proxy(pc.clone()), &url).unwrap();
        assert_eq!(s.unresolvable_http_targets(), vec![url.as_str()], "{host}");
        assert!(send(&mut s, &http_discover(1)).is_empty(), "{host}");
        // The PXE (TFTP) client of the same rule is unaffected.
        let (_, o) = only(send(&mut s, &pxe_client(MessageType::Discover, 2, 7)));
        assert_eq!(text(&o, code::BOOTFILE_NAME).as_deref(), Some("snp.efi"));
        // With a name server configured, the same URL is offered.
        let mut s = server_with(Mode::Proxy(pc), &url)
            .unwrap()
            .with_name_info(NameInfo {
                dns: vec![Ipv4Addr::new(192, 168, 1, 53)],
                domain: None,
            })
            .unwrap();
        assert!(s.unresolvable_http_targets().is_empty());
        let (_, o) = only(send(&mut s, &http_discover(1)));
        assert_eq!(text(&o, code::BOOTFILE_NAME).as_deref(), Some(url.as_str()));
    }
}

#[test]
fn full_mode_pool_dns_makes_a_hostname_url_resolvable() {
    let url = "http://boot.lab/x";
    let mut s = server_with(Mode::Full(pool(100, 110)), url).unwrap();
    assert!(s.unresolvable_http_targets().is_empty());
    let (_, o) = only(send(&mut s, &http_discover(1)));
    assert_eq!(text(&o, code::BOOTFILE_NAME).as_deref(), Some(url));
    let mut p = pool(100, 110);
    p.dns.clear();
    let mut s = server_with(Mode::Full(p), url).unwrap();
    assert_eq!(s.unresolvable_http_targets(), vec![url]);
    let (_, o) = only(send(&mut s, &http_discover(1)));
    assert!(!o.options.contains(code::BOOTFILE_NAME), "no unusable URL");
    assert_eq!(o.message_type(), Some(MessageType::Offer), "still a lease");
}

// ------------------------------------------------------------ httpboot.options

#[test]
fn name_info_goes_to_http_clients_when_configured() {
    let names = NameInfo {
        dns: vec![
            Ipv4Addr::new(192, 168, 1, 53),
            Ipv4Addr::new(192, 168, 1, 54),
        ],
        domain: Some("lab.example".into()),
    };
    let mut s = server_with(
        Mode::Proxy(ProxyConfig {
            answer_http: true,
            menu: None,
        }),
        "http://boot.lab/x64.efi",
    )
    .unwrap()
    .with_name_info(names)
    .unwrap();
    let (_, o) = only(send(&mut s, &http_discover(1)));
    assert_eq!(
        o.options.get(code::DNS),
        Some(&[192, 168, 1, 53, 192, 168, 1, 54][..])
    );
    assert_eq!(text(&o, code::DOMAIN_NAME).as_deref(), Some("lab.example"));
    // A PXE client of the same server is not sent them.
    let (_, o) = only(send(&mut s, &pxe_client(MessageType::Discover, 2, 7)));
    assert!(!o.options.contains(code::DNS));
    assert!(!o.options.contains(code::DOMAIN_NAME));
}

#[test]
fn the_pool_name_server_wins_over_name_info_and_the_domain_is_added() {
    let mut s = server_with(Mode::Full(pool(100, 110)), "http://192.168.1.1/x")
        .unwrap()
        .with_name_info(NameInfo {
            dns: vec![Ipv4Addr::new(10, 9, 9, 9)],
            domain: Some("lab.example".into()),
        })
        .unwrap();
    let (_, o) = only(send(&mut s, &http_discover(1)));
    assert_eq!(o.options.get(code::DNS), Some(&[192, 168, 1, 53][..]));
    assert_eq!(text(&o, code::DOMAIN_NAME).as_deref(), Some("lab.example"));
}

#[test]
fn nothing_is_required_for_an_ip_literal_url() {
    let mut s = server_with(
        Mode::Proxy(ProxyConfig {
            answer_http: true,
            menu: None,
        }),
        "http://192.168.1.1/x",
    )
    .unwrap();
    let (_, o) = only(send(&mut s, &http_discover(1)));
    assert_eq!(
        text(&o, code::BOOTFILE_NAME).as_deref(),
        Some("http://192.168.1.1/x")
    );
    assert!(!o.options.contains(code::DNS));
    assert!(!o.options.contains(code::DOMAIN_NAME));
}

#[test]
fn name_info_is_validated() {
    let build = |names: NameInfo| {
        server_with(Mode::Proxy(ProxyConfig::default()), "http://192.168.1.1/x")
            .unwrap()
            .with_name_info(names)
    };
    let one = Ipv4Addr::new(192, 168, 1, 53);
    assert!(
        build(NameInfo {
            dns: vec![one; 63],
            domain: None
        })
        .is_ok()
    );
    assert!(
        build(NameInfo {
            dns: vec![one; 64],
            domain: None
        })
        .is_err()
    );
    for bad in [
        Ipv4Addr::UNSPECIFIED,
        Ipv4Addr::BROADCAST,
        Ipv4Addr::new(224, 0, 0, 1),
    ] {
        assert!(
            build(NameInfo {
                dns: vec![bad],
                domain: None
            })
            .is_err(),
            "{bad}"
        );
    }
    let long = "a".repeat(255);
    for (d, ok) in [
        ("lab.example", true),
        ("a-b.c1", true),
        (long.as_str(), true),
        ("", false),
        ("a b", false),
        ("a_b", false),
        ("caf\u{e9}", false),
        ("a\0b", false),
        ("a\r\nb", false),
    ] {
        let r = build(NameInfo {
            dns: vec![],
            domain: Some(d.to_owned()),
        });
        assert_eq!(r.is_ok(), ok, "{d:?}");
    }
    assert!(
        build(NameInfo {
            dns: vec![],
            domain: Some("a".repeat(256))
        })
        .is_err()
    );
}

// ------------------------------------------------------------------ DHCPv6

mod v6 {
    use super::*;
    use pxekit_dhcp::v6::vendor_class::{
        OPTION_VENDOR_CLASS, UEFI_EXAMPLE_ENTERPRISE, VendorClassOption,
    };
    use pxekit_dhcp::v6::{
        Message, MessageArchExt, MessageType, Opt, Server, ServerConfig, V6BootTable, code,
    };

    const DUID: [u8; 6] = [0, 3, 0, 1, 2, 3];

    fn cfg(rules: Vec<(Vec<Arch>, String)>, default: Option<&str>) -> ServerConfig {
        ServerConfig {
            server_duid: DUID.to_vec(),
            boot: V6BootTable {
                rules,
                default_url: default.map(str::to_owned),
            },
            params: vec![],
            preference: None,
        }
    }

    fn server() -> Server {
        Server::new(cfg(
            vec![
                (vec![Arch(7)], "tftp://[2001:db8::1]/snp.efi".into()),
                (vec![Arch(16)], "http://[2001:db8::1]/x64http.efi".into()),
            ],
            None,
        ))
        .unwrap()
    }

    fn src() -> SocketAddrV6 {
        SocketAddrV6::new("fe80::1234".parse::<Ipv6Addr>().unwrap(), 546, 0, 7)
    }

    fn solicit(class: Option<(u32, &str)>, arch: Option<u16>) -> Message {
        let mut m = Message::new(MessageType::Solicit, [1, 2, 3]);
        m.set(code::CLIENTID, [9, 9, 9, 9]);
        m.set_oro(&[code::BOOTFILE_URL, OPTION_VENDOR_CLASS]);
        if let Some((ent, s)) = class {
            let o = VendorClassOption {
                enterprise: ent,
                items: vec![s.as_bytes().to_vec()],
            };
            m.set(OPTION_VENDOR_CLASS, o.encode().unwrap());
        }
        if let Some(a) = arch {
            m.set_client_arch(&[Arch(a)]);
        }
        m
    }

    fn answer(s: &Server, m: &Message) -> Option<Message> {
        s.handle(&m.encode().unwrap(), src())
            .into_iter()
            .next()
            .map(|d| Message::decode(&d.payload).unwrap())
    }

    #[test]
    fn advertise_answers_a_boot_class_with_the_bare_class_under_the_clients_number() {
        // UEFI 2.11 24.7.9.1.2: "must respond with an Advertisement that has Option 16 ... set to
        // HTTPClient"; 24.3.18.3 gives the same for `PXEClient`.
        for (ent, req, want) in [
            (
                UEFI_EXAMPLE_ENTERPRISE,
                "PXEClient:Arch:00007:UNDI:003016",
                "PXEClient",
            ),
            (UEFI_EXAMPLE_ENTERPRISE, "PXEClient", "PXEClient"),
            (0, "HTTPClient:Arch:00016:UNDI:003000", "HTTPClient"),
            (4242, "HTTPClient", "HTTPClient"),
        ] {
            let r = answer(&server(), &solicit(Some((ent, req)), Some(7))).unwrap();
            assert_eq!(r.msg_type, MessageType::Advertise);
            let o = VendorClassOption::decode(r.get(OPTION_VENDOR_CLASS).unwrap()).unwrap();
            assert_eq!(o.enterprise, ent, "the client's number, not a chosen one");
            assert_eq!(o.items, vec![want.as_bytes().to_vec()]);
        }
    }

    #[test]
    fn no_boot_class_no_option_16() {
        for class in [
            None,
            Some((1, "MSFT 5.0")),
            Some((1, "pxeclient")),
            Some((1, "PXEClient2")),
        ] {
            let r = answer(&server(), &solicit(class, Some(7))).unwrap();
            assert!(r.get(OPTION_VENDOR_CLASS).is_none(), "{class:?}");
            // The boot options are unaffected.
            assert!(r.get(code::BOOTFILE_URL).is_some());
        }
    }

    #[test]
    fn a_garbled_option_16_is_ignored_not_fatal() {
        for bad in [&[][..], &[0, 0, 0][..], &[0, 0, 1, 0x57, 0, 9, b'P'][..]] {
            let mut m = solicit(None, Some(7));
            m.options.push(Opt::new(OPTION_VENDOR_CLASS, bad));
            let r = answer(&server(), &m).expect("still answered");
            assert!(r.get(OPTION_VENDOR_CLASS).is_none());
            assert!(r.get(code::BOOTFILE_URL).is_some());
        }
    }

    #[test]
    fn every_bit_flip_of_a_class_solicit_is_decided_without_panic() {
        let bytes = solicit(Some((343, "HTTPClient:Arch:00016:UNDI:003000")), Some(16))
            .encode()
            .unwrap();
        let s = server();
        for n in 0..=bytes.len() {
            let _ = s.handle(&bytes[..n], src());
        }
        for_each_bit_flip(&bytes, |b| {
            for d in s.handle(b, src()) {
                // Whatever is sent decodes, and any option 16 in it is a bare boot class.
                let m = Message::decode(&d.payload).unwrap();
                if let Some(v) = m.get(OPTION_VENDOR_CLASS) {
                    let o = VendorClassOption::decode(v).unwrap();
                    assert_eq!(o.items.len(), 1);
                    assert!(matches!(&o.items[0][..], b"PXEClient" | b"HTTPClient"));
                }
            }
        });
    }

    #[test]
    fn boot_file_urls_are_checked_when_the_server_is_built() {
        let rule = |u: &str| vec![(vec![Arch(7)], u.to_owned())];
        for ok in [
            "tftp://[2001:db8::1]/snp.efi",
            "tftp://[2001:db8::1]/snp.efi;mode=octet",
            "tftp://boot.lab/snp.efi",
            "http://[2001:db8::1]:8080/x64.efi",
            "http://192.0.2.1/x64.efi",
            "TFTP://[2001:db8::1]/snp.efi",
        ] {
            assert!(Server::new(cfg(rule(ok), None)).is_ok(), "{ok}");
            assert!(Server::new(cfg(vec![], Some(ok))).is_ok(), "default {ok}");
        }
        for bad in [
            // RFC 5970 3.1: an IPv6 host must be in brackets.
            "tftp://2001:db8::1/snp.efi",
            // UEFI 24.3.18.1 prints this "server only" form, but ";" cannot follow an authority.
            "tftp://[FEDC:BA98:7654:3210:FEDC:BA98:7654:3210];mode=octet",
            "https://[2001:db8::1]/x",
            "ftp://[2001:db8::1]/x",
            "iscsi://[2001:db8::1]/x",
            "tftp:///snp.efi",
            "tftp://[2001:db8::1]/snp efi",
            "tftp://[2001:db8::1/snp.efi",
            "tftp://[2001:db8::g]/snp.efi",
            "tftp://u@[2001:db8::1]/snp.efi",
            "snp.efi",
            "",
        ] {
            assert!(Server::new(cfg(rule(bad), None)).is_err(), "{bad:?}");
            assert!(
                Server::new(cfg(vec![], Some(bad))).is_err(),
                "default {bad:?}"
            );
        }
    }

    #[test]
    fn the_offered_url_is_the_configured_string() {
        let r = answer(&server(), &solicit(Some((343, "PXEClient")), Some(16))).unwrap();
        assert_eq!(
            r.get(code::BOOTFILE_URL),
            Some(&b"http://[2001:db8::1]/x64http.efi"[..])
        );
        let u = BootUri::boot_file_url(
            std::str::from_utf8(r.get(code::BOOTFILE_URL).unwrap()).unwrap(),
        )
        .unwrap();
        assert!(u.require_ip_literal().is_ok());
    }
}
