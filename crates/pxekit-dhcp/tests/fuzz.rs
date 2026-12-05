//! Seeded mutation fuzzing. Every target must return (never panic) on any
//! mutation of a valid packet and on every prefix of one; values that
//! decode must survive a re-encode.
//!
//! Set `PXEKIT_FUZZ_ITERATIONS` to run longer (default 2000 per target).

mod common;

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddrV4, SocketAddrV6};

use common::*;
use pxekit_dhcp::pxe::{
    BootItem, BootServer, ClientUuid, MenuItem, MenuPrompt, Ndi, PxeVendorOptions, VendorClass,
    parse_arch_list,
};
use pxekit_dhcp::v4::{self, MessageType, ProxyConfig, Received};
use pxekit_dhcp::v6;
use pxekit_dhcp::v6::MessageArchExt;

fn iterations() -> usize {
    std::env::var("PXEKIT_FUZZ_ITERATIONS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(2000)
}

fn mutate(rng: &mut SplitMix64, seed: &[u8]) -> Vec<u8> {
    let mut b = seed.to_vec();
    for _ in 0..=rng.below(4) {
        match rng.below(7) {
            0 if !b.is_empty() => {
                let i = rng.below(b.len());
                b[i] ^= 1 << rng.below(8);
            }
            1 if !b.is_empty() => {
                let i = rng.below(b.len());
                b[i] = [0, 1, 255, 254][rng.below(4)];
            }
            2 if !b.is_empty() => {
                let i = rng.below(b.len());
                b[i] = rng.byte();
            }
            3 => {
                let n = rng.below(b.len() + 1);
                b.truncate(n);
            }
            4 => {
                let i = rng.below(b.len() + 1);
                for _ in 0..=rng.below(8) {
                    b.insert(i, rng.byte());
                }
            }
            5 if !b.is_empty() => {
                let i = rng.below(b.len());
                let j = (i + rng.below(16)).min(b.len());
                b.drain(i..j);
            }
            6 if !b.is_empty() => {
                // duplicate a chunk
                let i = rng.below(b.len());
                let j = (i + rng.below(32)).min(b.len());
                let chunk = b[i..j].to_vec();
                for (k, c) in chunk.into_iter().enumerate() {
                    b.insert(i + k, c);
                }
            }
            _ => {}
        }
    }
    b
}

fn v4_seeds() -> Vec<Vec<u8>> {
    let mut seeds = Vec::new();
    seeds.push(
        pxe_client(MessageType::Discover, 1, 7)
            .encode(1472)
            .unwrap(),
    );
    let mut m = pxe_client(MessageType::Request, 2, 0);
    m.options.set_ipv4(v4::code::SERVER_ID, SERVER_IP);
    m.options
        .set_ipv4(v4::code::REQUESTED_IP, Ipv4Addr::new(192, 168, 1, 100));
    m.options
        .set(v4::code::PARAM_REQUEST_LIST, [1, 3, 6, 43, 60, 66, 67]);
    seeds.push(m.encode(1472).unwrap());
    // Overloaded message with a long option split across fields.
    let mut m = pxe_client(MessageType::Inform, 3, 9);
    m.options.set(v4::code::DOMAIN_NAME, vec![b'd'; 100]);
    m.options.set(v4::code::HOST_NAME, vec![b'h'; 40]);
    seeds.push(m.encode(300).unwrap());
    let vo = PxeVendorOptions {
        discovery_control: Some(8),
        boot_servers: vec![BootServer {
            kind: 1,
            addrs: vec![SERVER_IP],
        }],
        boot_menu: vec![MenuItem {
            kind: 1,
            desc: b"x".to_vec(),
        }],
        menu_prompt: Some(MenuPrompt {
            timeout: 1,
            prompt: b"p".to_vec(),
        }),
        boot_item: Some(BootItem { kind: 1, layer: 0 }),
        credential_types: vec![1],
        ..Default::default()
    };
    let mut m = pxe_client(MessageType::Request, 4, 7);
    m.options
        .set(v4::code::VENDOR_SPECIFIC, vo.encode().unwrap());
    seeds.push(m.encode(1472).unwrap());
    seeds
}

fn servers() -> Vec<v4::Server> {
    vec![
        full_server(100, 103),
        proxy_server(ProxyConfig {
            answer_http: true,
            menu: None,
        }),
        proxy_server(ProxyConfig {
            answer_http: false,
            menu: Some(v4::MenuConfig {
                boot_server_type: 1,
                menu_text: "m".into(),
                prompt: "p".into(),
                timeout: 1,
            }),
        }),
    ]
}

fn exercise_v4(servers: &mut [v4::Server], data: &[u8], now: u64) {
    if let Ok(m) = v4::Message::decode(data) {
        if m.has_cookie {
            if let Ok(re) = m.encode(8192) {
                let back = v4::Message::decode(&re).expect("re-encoded message decodes");
                assert_eq!(back, m, "round trip of {data:?}");
            }
        }
        for c in [93u8, 94, 97, 43, 60] {
            if let Some(v) = m.options.get(c) {
                let _ = parse_arch_list(v);
                let _ = Ndi::parse(v);
                let _ = ClientUuid::parse(v);
                let _ = VendorClass::parse(v);
                let _ = PxeVendorOptions::decode(v);
            }
        }
    }
    for s in servers.iter_mut() {
        for port in [67u16, 4011] {
            for rep in s.handle(&Received {
                data,
                src: SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 1), 68),
                local_port: port,
                now,
            }) {
                // Everything the server emits must itself decode.
                v4::Message::decode(&rep.payload).expect("server emitted a bad packet");
                assert!(rep.payload.len() <= 1472);
            }
        }
    }
}

#[test]
fn v4_mutation_fuzz_never_panics() {
    let seeds = v4_seeds();
    let mut servers = servers();
    let mut rng = SplitMix64(0x5EED_0001);
    for i in 0..iterations() {
        let seed = &seeds[rng.below(seeds.len())];
        let data = mutate(&mut rng, seed);
        exercise_v4(&mut servers, &data, i as u64);
    }
}

#[test]
fn v4_every_prefix_of_every_seed_is_safe() {
    let mut servers = servers();
    for seed in v4_seeds() {
        for cut in 0..=seed.len() {
            exercise_v4(&mut servers, &seed[..cut], 0);
        }
    }
}

#[test]
fn v4_random_bytes_are_safe() {
    let mut servers = servers();
    let mut rng = SplitMix64(0x5EED_0002);
    for _ in 0..iterations() / 4 {
        let n = rng.below(700);
        let data: Vec<u8> = (0..n).map(|_| rng.byte()).collect();
        exercise_v4(&mut servers, &data, 0);
        // The same bytes behind a valid header and cookie.
        let mut framed = vec![0u8; 240];
        framed[0] = 1;
        framed[1] = 1;
        framed[2] = 6;
        framed[236..240].copy_from_slice(&v4::MAGIC_COOKIE);
        framed.extend_from_slice(&data);
        exercise_v4(&mut servers, &framed, 0);
    }
}

#[test]
fn v4_allocation_is_bounded_under_hostile_option_floods() {
    // 1400 one-byte options with distinct-ish codes must not blow up and
    // must decode to at most 254 distinct entries.
    let mut buf = vec![0u8; 240];
    buf[0] = 1;
    buf[2] = 6;
    buf[236..240].copy_from_slice(&v4::MAGIC_COOKIE);
    for i in 0..460usize {
        let c = 1 + u8::try_from(i % 250).unwrap();
        // 52 is the overload option and has its own length rules.
        buf.extend_from_slice(&[if c == 52 { 200 } else { c }, 1, 7]);
    }
    let m = v4::Message::decode(&buf).unwrap();
    assert!(m.options.len() <= 250);
    let total: usize = m.options.iter().map(|(_, v)| v.len()).sum();
    assert!(total <= buf.len());
}

#[test]
fn pxe_parsers_survive_mutation() {
    let vo = PxeVendorOptions {
        discovery_control: Some(3),
        mcast_addr: Some(Ipv4Addr::new(224, 0, 1, 2)),
        boot_servers: vec![BootServer {
            kind: 1,
            addrs: vec![SERVER_IP, SERVER_IP],
        }],
        boot_menu: vec![MenuItem {
            kind: 1,
            desc: b"abc".to_vec(),
        }],
        menu_prompt: Some(MenuPrompt {
            timeout: 2,
            prompt: b"go".to_vec(),
        }),
        credential_types: vec![1, 2],
        boot_item: Some(BootItem { kind: 1, layer: 2 }),
        other: vec![(11, vec![1])],
    };
    let seeds = [
        vo.encode().unwrap(),
        b"PXEClient:Arch:00007:UNDI:003016".to_vec(),
        b"HTTPClient:Arch:00016:UNDI:003001".to_vec(),
        vec![0, 7, 0, 0],
        vec![0; 17],
    ];
    let mut rng = SplitMix64(0x5EED_0003);
    for _ in 0..iterations() {
        let idx = rng.below(seeds.len());
        let data = mutate(&mut rng, &seeds[idx]);
        if let Ok(o) = PxeVendorOptions::decode(&data) {
            // Decoded values re-encode (when sub-options fit) and decode equal.
            if let Ok(enc) = o.encode() {
                let again = PxeVendorOptions::decode(&enc).unwrap();
                assert_eq!(again, o);
            }
        }
        if let Some(vc) = VendorClass::parse(&data) {
            let s = vc.to_client_string();
            assert_eq!(VendorClass::parse(s.as_bytes()), Some(vc));
        }
        let _ = parse_arch_list(&data);
        let _ = Ndi::parse(&data);
        let _ = ClientUuid::parse(&data);
    }
}

fn v6_seeds() -> Vec<Vec<u8>> {
    use v6::{IaNa, Message, Opt, code};
    let mut a = Message::new(v6::MessageType::Solicit, [1, 2, 3]);
    a.set(code::CLIENTID, [1, 2, 3, 4]);
    a.set_oro(&[59, 60, 61]);
    a.set_client_arch(&[pxekit_dhcp::pxe::Arch(7)]);
    a.set(code::NII, [1, 3, 16]);
    a.options.push(Opt::new(
        code::IA_NA,
        IaNa {
            iaid: 5,
            t1: 0,
            t2: 0,
            options: vec![Opt::new(code::IAADDR, [0u8; 24])],
        }
        .encode()
        .unwrap(),
    ));
    let mut b = Message::new(v6::MessageType::Request, [4, 5, 6]);
    b.set(code::CLIENTID, [1, 2, 3, 4]);
    b.set(code::SERVERID, [0, 3, 0, 1, 2, 3]);
    b.set_oro(&[59]);
    let mut c = Message::new(v6::MessageType::InformationRequest, [7, 8, 9]);
    c.set_oro(&[59, 60]);
    vec![
        a.encode().unwrap(),
        b.encode().unwrap(),
        c.encode().unwrap(),
    ]
}

fn exercise_v6(s: &v6::Server, data: &[u8]) {
    if let Ok(m) = v6::Message::decode(data) {
        assert_eq!(v6::Message::decode(&m.encode().unwrap()).unwrap(), m);
        let _ = m.oro();
        let _ = m.client_arch();
        let _ = m.nii();
        for ia in m.ia_nas() {
            let _ = ia.addresses();
        }
        if let Some(p) = m.get(v6::code::BOOTFILE_PARAM) {
            let _ = v6::parse_bootfile_params(p);
        }
    }
    let src = SocketAddrV6::new(Ipv6Addr::LOCALHOST, 546, 0, 0);
    for d in s.handle(data, src) {
        v6::Message::decode(&d.payload).expect("server emitted a bad packet");
    }
}

fn v6_server() -> v6::Server {
    v6::Server::new(v6::ServerConfig {
        server_duid: vec![0, 3, 0, 1, 2, 3],
        boot: v6::V6BootTable {
            rules: vec![(vec![pxekit_dhcp::pxe::Arch(7)], "tftp://h/f".into())],
            default_url: Some("tftp://h/d".into()),
        },
        params: vec!["a".into()],
        preference: Some(1),
    })
    .unwrap()
}

#[test]
fn v6_mutation_fuzz_never_panics() {
    let s = v6_server();
    let seeds = v6_seeds();
    let mut rng = SplitMix64(0x5EED_0004);
    for _ in 0..iterations() {
        let idx = rng.below(seeds.len());
        let data = mutate(&mut rng, &seeds[idx]);
        exercise_v6(&s, &data);
    }
}

#[test]
fn v6_every_prefix_is_safe() {
    let s = v6_server();
    for seed in v6_seeds() {
        for cut in 0..=seed.len() {
            exercise_v6(&s, &seed[..cut]);
        }
    }
}

#[test]
fn v6_random_bytes_are_safe() {
    let s = v6_server();
    let mut rng = SplitMix64(0x5EED_0005);
    for _ in 0..iterations() / 4 {
        let n = rng.below(300);
        let data: Vec<u8> = (0..n).map(|_| rng.byte()).collect();
        exercise_v6(&s, &data);
    }
}

#[test]
fn splitmix64_matches_reference_vector() {
    // Reference outputs for seed 0 from the splitmix64 definition
    // (Vigna), used so a typo in the generator cannot silently weaken the
    // fuzz corpus.
    let mut r = SplitMix64(0);
    assert_eq!(r.next(), 0xE220_A839_7B1D_CDAF);
    assert_eq!(r.next(), 0x6E78_9E6A_A1B9_65F4);
}
