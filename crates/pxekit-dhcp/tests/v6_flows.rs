//! `DHCPv6` stateless boot server flows.
#![allow(clippy::many_single_char_names, clippy::assert_is_empty)]

use std::net::{Ipv6Addr, SocketAddrV6};

use pxekit_dhcp::pxe::Arch;
use pxekit_dhcp::v6::MessageArchExt;
use pxekit_dhcp::v6::vendor_class::{
    OPTION_VENDOR_CLASS, UEFI_EXAMPLE_ENTERPRISE, VendorClassOption,
};
use pxekit_dhcp::v6::{
    IaNa, Message, MessageType, Opt, Server, ServerConfig, StatusCode, V6BootTable, code,
    parse_bootfile_params,
};

const DUID: [u8; 6] = [0, 3, 0, 1, 2, 3];
const CLIENT_DUID: [u8; 4] = [9, 9, 9, 9];

fn server() -> Server {
    Server::new(ServerConfig {
        server_duid: DUID.to_vec(),
        boot: V6BootTable {
            rules: vec![
                (
                    vec![Arch::EFI_X86_64],
                    "tftp://[2001:db8::1]/snp.efi".into(),
                ),
                (vec![Arch(0)], "tftp://[2001:db8::1]/bios.bin".into()),
            ],
            default_url: Some("tftp://[2001:db8::1]/default.efi".into()),
        },
        params: vec!["root=/dev/nfs".into(), "quiet".into()],
        preference: Some(255),
    })
    .unwrap()
}

fn src() -> SocketAddrV6 {
    SocketAddrV6::new("fe80::1234".parse::<Ipv6Addr>().unwrap(), 546, 0, 7)
}

fn msg(t: MessageType) -> Message {
    let mut m = Message::new(t, [1, 2, 3]);
    m.set(code::CLIENTID, CLIENT_DUID);
    m.set_oro(&[code::BOOTFILE_URL, code::BOOTFILE_PARAM]);
    m
}

fn run(s: &Server, m: &Message) -> Vec<(SocketAddrV6, Message)> {
    s.handle(&m.encode().unwrap(), src())
        .into_iter()
        .map(|d| (d.dst, Message::decode(&d.payload).unwrap()))
        .collect()
}

fn one(s: &Server, m: &Message) -> (SocketAddrV6, Message) {
    let mut v = run(s, m);
    assert_eq!(v.len(), 1);
    v.pop().unwrap()
}

#[test]
fn information_request_gets_boot_options() {
    let (dst, r) = one(&server(), &msg(MessageType::InformationRequest));
    assert_eq!(dst, SocketAddrV6::new(*src().ip(), 546, 0, 7));
    assert_eq!(r.msg_type, MessageType::Reply);
    assert_eq!(r.xid, [1, 2, 3]);
    assert_eq!(r.server_id(), Some(&DUID[..]));
    assert_eq!(r.client_id(), Some(&CLIENT_DUID[..]));
    // No arch option from the client: the default URL.
    assert_eq!(
        r.get(code::BOOTFILE_URL),
        Some(&b"tftp://[2001:db8::1]/default.efi"[..])
    );
    assert!(r.get(code::CLIENT_ARCH_TYPE).is_none());
    assert_eq!(
        parse_bootfile_params(r.get(code::BOOTFILE_PARAM).unwrap()).unwrap(),
        vec![b"root=/dev/nfs".to_vec(), b"quiet".to_vec()]
    );
    assert!(r.ia_nas().is_empty());
}

#[test]
fn boot_options_only_when_requested() {
    let mut m = msg(MessageType::InformationRequest);
    m.set_oro(&[23]);
    let (_, r) = one(&server(), &m);
    assert!(r.get(code::BOOTFILE_URL).is_none());
    assert!(r.get(code::BOOTFILE_PARAM).is_none());
    m.options.retain(|o| o.code != code::ORO);
    let (_, r) = one(&server(), &m);
    assert!(r.get(code::BOOTFILE_URL).is_none());
    // URL requested but not params: no params.
    m.set_oro(&[code::BOOTFILE_URL]);
    let (_, r) = one(&server(), &m);
    assert!(r.get(code::BOOTFILE_URL).is_some());
    assert!(r.get(code::BOOTFILE_PARAM).is_none());
    // Odd-length ORO is treated as absent.
    m.set(code::ORO, [0, 59, 0]);
    let (_, r) = one(&server(), &m);
    assert!(r.get(code::BOOTFILE_URL).is_none());
}

#[test]
fn url_follows_client_architecture() {
    for (archs, want) in [
        (vec![Arch::EFI_X86_64], Some("tftp://[2001:db8::1]/snp.efi")),
        (vec![Arch(0)], Some("tftp://[2001:db8::1]/bios.bin")),
        // First listed that has a rule wins; unknown ones are skipped.
        (
            vec![Arch(99), Arch(0), Arch::EFI_X86_64],
            Some("tftp://[2001:db8::1]/bios.bin"),
        ),
        (vec![Arch(99)], None),
    ] {
        let mut m = msg(MessageType::InformationRequest);
        m.set_client_arch(&archs);
        let (_, r) = one(&server(), &m);
        assert_eq!(
            r.get(code::BOOTFILE_URL)
                .map(|u| String::from_utf8(u.to_vec()).unwrap()),
            want.map(str::to_owned),
            "{archs:?}"
        );
        if let Some(url) = want {
            // RFC 5970 section 3.3: echo the supported type only, the one
            // that matched.
            let matched = if url.ends_with("snp.efi") {
                Arch::EFI_X86_64
            } else {
                Arch(0)
            };
            assert_eq!(r.client_arch().unwrap().unwrap(), vec![matched]);
        } else {
            assert!(r.get(code::CLIENT_ARCH_TYPE).is_none());
        }
    }
}

#[test]
fn malformed_arch_option_is_ignored_as_if_absent() {
    let mut m = msg(MessageType::InformationRequest);
    m.set(code::CLIENT_ARCH_TYPE, [0, 7, 0]);
    let (_, r) = one(&server(), &m);
    assert!(r.get(code::BOOTFILE_URL).is_some());
}

#[test]
fn information_request_validation() {
    let s = server();
    // Foreign server id: discard. Our own: accept. No client id: accept.
    let mut m = msg(MessageType::InformationRequest);
    m.set(code::SERVERID, [1, 1]);
    assert!(run(&s, &m).is_empty());
    m.set(code::SERVERID, DUID);
    assert_eq!(run(&s, &m).len(), 1);
    let mut m = msg(MessageType::InformationRequest);
    m.options.retain(|o| o.code != code::CLIENTID);
    let (_, r) = one(&s, &m);
    assert!(r.client_id().is_none());
    // RFC 9915 section 16.12: an IA option means discard.
    for ia in [code::IA_NA, 4, 25] {
        let mut m = msg(MessageType::InformationRequest);
        m.options.push(Opt::new(ia, [0u8; 12]));
        assert!(run(&s, &m).is_empty(), "IA option {ia}");
    }
}

#[test]
fn solicit_gets_advertise_with_no_addresses_status() {
    let mut m = msg(MessageType::Solicit);
    m.set_client_arch(&[Arch::EFI_X86_64]);
    for iaid in [1u32, 2] {
        m.options.push(Opt::new(
            code::IA_NA,
            IaNa {
                iaid,
                t1: 0,
                t2: 0,
                options: vec![],
            }
            .encode()
            .unwrap(),
        ));
    }
    m.set(code::RAPID_COMMIT, []);
    let (_, r) = one(&server(), &m);
    assert_eq!(r.msg_type, MessageType::Advertise);
    assert_eq!(r.get(code::PREFERENCE), Some(&[255][..]));
    assert_eq!(
        r.get(code::BOOTFILE_URL),
        Some(&b"tftp://[2001:db8::1]/snp.efi"[..])
    );
    let ias = r.ia_nas();
    assert_eq!(ias.iter().map(|i| i.iaid).collect::<Vec<_>>(), vec![1, 2]);
    for ia in &ias {
        assert!(ia.addresses().is_empty());
        let st = StatusCode::decode(&ia.options[0].data).unwrap();
        assert_eq!(st.status, StatusCode::NO_ADDRS_AVAIL);
    }
    // Rapid commit is not honoured: still an ADVERTISE, option not echoed.
    assert!(r.get(code::RAPID_COMMIT).is_none());
}

#[test]
fn solicit_validation() {
    let s = server();
    let mut m = msg(MessageType::Solicit);
    m.set(code::SERVERID, DUID); // RFC 9915 section 16.2: must not include one
    assert!(run(&s, &m).is_empty());
    let mut m = msg(MessageType::Solicit);
    m.options.retain(|o| o.code != code::CLIENTID);
    assert!(run(&s, &m).is_empty());
}

#[test]
fn request_gets_reply_only_when_addressed_to_us() {
    let s = server();
    let mut m = msg(MessageType::Request);
    assert!(run(&s, &m).is_empty(), "no server id");
    m.set(code::SERVERID, [7, 7]);
    assert!(run(&s, &m).is_empty(), "foreign server id");
    m.set(code::SERVERID, DUID);
    let (_, r) = one(&s, &m);
    assert_eq!(r.msg_type, MessageType::Reply);
    assert!(r.get(code::BOOTFILE_URL).is_some());
    m.options.retain(|o| o.code != code::CLIENTID);
    assert!(run(&s, &m).is_empty(), "no client id");
}

#[test]
fn other_message_types_and_garbage_are_ignored() {
    let s = server();
    for t in [
        MessageType::Advertise,
        MessageType::Reply,
        MessageType::Confirm,
        MessageType::Renew,
        MessageType::Rebind,
        MessageType::Release,
        MessageType::Decline,
        MessageType::Reconfigure,
    ] {
        let mut m = msg(t);
        m.set(code::SERVERID, DUID);
        assert!(run(&s, &m).is_empty(), "{t:?}");
    }
    assert!(s.handle(&[], src()).is_empty());
    assert!(s.handle(&[12, 0, 0, 0], src()).is_empty()); // relay-forward
    assert!(s.handle(&[11, 0, 0, 0, 0, 1, 0, 9], src()).is_empty());
}

#[test]
fn config_validation() {
    assert!(
        Server::new(ServerConfig {
            server_duid: vec![],
            boot: V6BootTable::default(),
            params: vec![],
            preference: None,
        })
        .is_err()
    );
}

#[test]
fn boot_options_also_go_to_a_client_whose_vendor_class_says_it_is_booting() {
    // `dhcp6.oro`: no Option Request at all, or one that does not name the boot options.
    let class = |s: &str| {
        VendorClassOption {
            enterprise: UEFI_EXAMPLE_ENTERPRISE,
            items: vec![s.as_bytes().to_vec()],
        }
        .encode()
        .unwrap()
    };
    for word in [
        "PXEClient:Arch:00007:UNDI:003016",
        "HTTPClient:Arch:00016:UNDI:003001",
    ] {
        for oro in [None, Some(23u16)] {
            let mut m = msg(MessageType::InformationRequest);
            m.options.retain(|o| o.code != code::ORO);
            if let Some(c) = oro {
                m.set_oro(&[c]);
            }
            m.set_client_arch(&[Arch::EFI_X86_64]);
            m.set(OPTION_VENDOR_CLASS, class(word));
            let (_, r) = one(&server(), &m);
            assert_eq!(
                r.get(code::BOOTFILE_URL),
                Some(&b"tftp://[2001:db8::1]/snp.efi"[..]),
                "{word} {oro:?}"
            );
            assert!(r.get(code::BOOTFILE_PARAM).is_some(), "{word} {oro:?}");
        }
    }
    // A vendor class that is not a boot class asks for nothing.
    let mut m = msg(MessageType::InformationRequest);
    m.options.retain(|o| o.code != code::ORO);
    m.set(OPTION_VENDOR_CLASS, class("MSFT 5.0"));
    let (_, r) = one(&server(), &m);
    assert!(r.get(code::BOOTFILE_URL).is_none());
    assert!(r.get(code::BOOTFILE_PARAM).is_none());
}
