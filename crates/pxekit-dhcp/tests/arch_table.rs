//! ROADMAP `pxe.arch-table`: client architecture to boot file name and optional boot server,
//! configured by the user; no match is a refusal the caller can log, never a default image.

#![allow(clippy::assert_is_empty)]

mod common;

use std::net::Ipv4Addr;

use common::*;
use pxekit_dhcp::pxe::Arch;
use pxekit_dhcp::v4::{
    ArchRule, BootTable, IpxeScript, Message, MessageType, Mode, ProxyConfig, Server, ServerConfig,
    code,
};

const OTHER: Ipv4Addr = Ipv4Addr::new(192, 168, 1, 9);

fn config(boot_server: Option<Ipv4Addr>, mode: Mode) -> ServerConfig {
    let mut boot = boot_table();
    for r in &mut boot.rules {
        if r.archs.contains(&Arch::EFI_X86_64) {
            r.boot_server = boot_server;
        }
    }
    ServerConfig {
        server_ip: SERVER_IP,
        next_server: SERVER_IP,
        mode,
        boot,
        max_reply_len: 1472,
    }
}

fn proxy_mode() -> Mode {
    Mode::Proxy(ProxyConfig {
        answer_http: true,
        menu: None,
    })
}

fn offer(s: &mut Server, m: &Message) -> Message {
    only(send(s, m)).1
}

#[test]
fn a_row_with_a_boot_server_sends_the_client_there() {
    for mode in [proxy_mode(), Mode::Full(pool(100, 110))] {
        let mut s = Server::new(config(Some(OTHER), mode)).unwrap();
        let r = offer(&mut s, &pxe_client(MessageType::Discover, 1, 7));
        assert_eq!(r.siaddr, OTHER);
        assert_eq!(
            text(&r, code::TFTP_SERVER_NAME).as_deref(),
            Some("192.168.1.9")
        );
        assert_eq!(text(&r, code::BOOTFILE_NAME).as_deref(), Some("snp.efi"));
        // The DHCP server is still this one.
        assert_eq!(r.options.get_ipv4(code::SERVER_ID), Some(SERVER_IP));
        // A row without a boot server keeps the configured next server.
        let r = offer(&mut s, &pxe_client(MessageType::Discover, 2, 0));
        assert_eq!(r.siaddr, SERVER_IP);
        assert_eq!(
            text(&r, code::BOOTFILE_NAME).as_deref(),
            Some("undionly.kpxe")
        );
    }
}

#[test]
fn the_ipxe_script_is_not_a_row_and_keeps_the_next_server() {
    let mut cfg = config(Some(OTHER), proxy_mode());
    cfg.boot.ipxe = Some(IpxeScript {
        tftp_file: Some("chain.ipxe".into()),
        http_url: None,
    });
    let mut s = Server::new(cfg).unwrap();
    let mut m = pxe_client(MessageType::Discover, 1, 7);
    m.options.set(code::USER_CLASS, *b"iPXE");
    let r = offer(&mut s, &m);
    assert_eq!(text(&r, code::BOOTFILE_NAME).as_deref(), Some("chain.ipxe"));
    assert_eq!(r.siaddr, SERVER_IP);
}

#[test]
fn a_boot_server_that_is_not_a_unicast_address_is_refused() {
    for bad in [
        Ipv4Addr::UNSPECIFIED,
        Ipv4Addr::BROADCAST,
        Ipv4Addr::new(224, 0, 0, 1),
    ] {
        assert!(
            Server::new(config(Some(bad), proxy_mode())).is_err(),
            "{bad}"
        );
    }
}

#[test]
fn an_architecture_with_no_entry_is_refused_and_gets_no_default_image() {
    // Architecture 11 has no row, and an empty table has none for any.
    let mut proxy = Server::new(config(None, proxy_mode())).unwrap();
    let m = pxe_client(MessageType::Discover, 1, 11);
    assert!(proxy.has_no_boot_target(&m));
    assert!(send(&mut proxy, &m).is_empty());

    let mut full = Server::new(config(None, Mode::Full(pool(100, 110)))).unwrap();
    assert!(full.has_no_boot_target(&m));
    let r = offer(&mut full, &m);
    assert!(r.file.is_empty());
    assert_eq!(r.siaddr, Ipv4Addr::UNSPECIFIED);
    assert!(!r.options.contains(code::BOOTFILE_NAME));
    assert!(!r.options.contains(code::TFTP_SERVER_NAME));

    let mut empty = config(None, proxy_mode());
    empty.boot = BootTable::default();
    let mut s = Server::new(empty).unwrap();
    for arch in [0, 7, 16] {
        let m = pxe_client(MessageType::Discover, 1, arch);
        assert!(s.has_no_boot_target(&m), "{arch}");
        assert!(send(&mut s, &m).is_empty(), "{arch}");
    }
}

#[test]
fn only_a_boot_client_without_a_target_counts_as_refused() {
    let s = Server::new(config(None, proxy_mode())).unwrap();
    assert!(!s.has_no_boot_target(&pxe_client(MessageType::Discover, 1, 7)));
    assert!(!s.has_no_boot_target(&client(MessageType::Discover, 1)));
    let mut table = boot_table();
    table.rules.push(ArchRule {
        archs: vec![Arch(11)],
        tftp_file: None,
        http_url: None,
        boot_server: None,
    });
    let mut cfg = config(None, proxy_mode());
    cfg.boot = table;
    let s = Server::new(cfg).unwrap();
    assert!(
        s.has_no_boot_target(&pxe_client(MessageType::Discover, 1, 11)),
        "a row that names no file is no entry"
    );
}
