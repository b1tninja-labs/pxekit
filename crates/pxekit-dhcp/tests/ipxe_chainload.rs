//! iPXE chainload selection: a client whose user class (option 77) is `iPXE` gets the configured
//! script instead of the per-architecture program, everything else is unchanged.

mod common;

use common::*;
use pxekit_dhcp::user_class::UserClasses;
use pxekit_dhcp::v4::{IpxeScript, Message, MessageType, ProxyConfig, Server, ServerConfig, code};

fn table() -> pxekit_dhcp::v4::BootTable {
    let mut t = boot_table();
    t.ipxe = Some(IpxeScript {
        tftp_file: Some("chain.ipxe".into()),
        http_url: Some("http://192.168.1.1/chain.ipxe".into()),
    });
    t
}

fn full() -> Server {
    Server::new(ServerConfig {
        server_ip: SERVER_IP,
        next_server: SERVER_IP,
        mode: pxekit_dhcp::v4::Mode::Full(pool(100, 110)),
        boot: table(),
        max_reply_len: 1472,
    })
    .unwrap()
}

fn offer_file(s: &mut Server, m: &Message) -> String {
    let (_, o) = only(send(s, m));
    text(&o, code::BOOTFILE_NAME).expect("boot file")
}

fn with_class(arch: u16, value: Option<&[u8]>) -> Message {
    let mut m = pxe_client(MessageType::Discover, 1, arch);
    if let Some(v) = value {
        m.options.set(code::USER_CLASS, v);
    }
    m
}

#[test]
fn no_user_class_gets_the_architecture_program() {
    let mut s = full();
    assert_eq!(offer_file(&mut s, &with_class(0, None)), "undionly.kpxe");
}

#[test]
fn plain_ipxe_string_gets_the_script() {
    let mut s = full();
    assert_eq!(
        offer_file(&mut s, &with_class(0, Some(b"iPXE"))),
        "chain.ipxe"
    );
    // siaddr and the legacy file field agree with option 67.
    let (_, o) = only(send(&mut s, &with_class(7, Some(b"iPXE"))));
    assert_eq!(o.file, b"chain.ipxe");
    assert_eq!(o.siaddr, SERVER_IP);
}

#[test]
fn rfc3004_form_gets_the_script_even_among_other_classes() {
    let mut s = full();
    let v = UserClasses::encode_rfc3004(&[b"lab", b"iPXE"]);
    assert_eq!(offer_file(&mut s, &with_class(7, Some(&v))), "chain.ipxe");
}

#[test]
fn unknown_or_miscased_class_falls_back() {
    let mut s = full();
    for v in [
        &b"ipxe"[..],
        b"IPXE",
        b"gPXE",
        b"iPXE2",
        b"\x00",
        b"\xff\xff",
    ] {
        assert_eq!(
            offer_file(&mut s, &with_class(0, Some(v))),
            "undionly.kpxe",
            "{v:?}"
        );
    }
}

#[test]
fn without_a_configured_script_ipxe_gets_the_normal_program() {
    let mut s = full_server(100, 110);
    assert_eq!(
        offer_file(&mut s, &with_class(0, Some(b"iPXE"))),
        "undionly.kpxe"
    );
}

#[test]
fn http_client_gets_the_url_and_a_script_with_only_a_file_name_does_not_hit_it() {
    let mut s = full();
    let mut m = client(MessageType::Discover, 2);
    as_boot_client(&mut m, "HTTPClient", 16);
    m.options.set(code::USER_CLASS, b"iPXE");
    assert_eq!(offer_file(&mut s, &m), "http://192.168.1.1/chain.ipxe");

    let mut t = boot_table();
    t.ipxe = Some(IpxeScript {
        tftp_file: Some("chain.ipxe".into()),
        http_url: None,
    });
    let mut s = Server::new(ServerConfig {
        server_ip: SERVER_IP,
        next_server: SERVER_IP,
        mode: pxekit_dhcp::v4::Mode::Full(pool(100, 110)),
        boot: t,
        max_reply_len: 1472,
    })
    .unwrap();
    assert_eq!(
        offer_file(&mut s, &m),
        "http://192.168.1.1/boot/x64http.efi"
    );
}

#[test]
fn proxy_offer_and_boot_service_ack_both_use_the_script() {
    let mut s = Server::new(ServerConfig {
        server_ip: SERVER_IP,
        next_server: SERVER_IP,
        mode: pxekit_dhcp::v4::Mode::Proxy(ProxyConfig::default()),
        boot: table(),
        max_reply_len: 1472,
    })
    .unwrap();
    assert_eq!(
        offer_file(&mut s, &with_class(7, Some(b"iPXE"))),
        "chain.ipxe"
    );
    assert_eq!(offer_file(&mut s, &with_class(7, None)), "snp.efi");
    let mut r = with_class(7, Some(b"iPXE"));
    r.options
        .set(code::MESSAGE_TYPE, [MessageType::Request.to_u8()]);
    let rx = send_at(&mut s, &r, from_host(), 4011, 0);
    let (_, ack) = only(rx);
    assert_eq!(
        text(&ack, code::BOOTFILE_NAME).as_deref(),
        Some("chain.ipxe")
    );
}

fn from_host() -> std::net::SocketAddrV4 {
    std::net::SocketAddrV4::new(std::net::Ipv4Addr::new(192, 168, 1, 77), 68)
}

#[test]
fn hostile_option_77_never_panics_or_breaks_the_reply() {
    let mut s = full();
    let seed = b"\x03abc\x04iPXE";
    for_each_bit_flip(seed, |v| {
        let _ = send(&mut s, &with_class(0, Some(v)));
    });
    for n in 0..=seed.len() {
        let _ = send(&mut s, &with_class(0, Some(&seed[..n])));
    }
}
