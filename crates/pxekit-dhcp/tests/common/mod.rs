//! Shared helpers for the integration tests.
#![allow(dead_code)]

use std::net::{Ipv4Addr, SocketAddrV4};

use pxekit_dhcp::pxe::Arch;
use pxekit_dhcp::v4::{
    ArchRule, BootTable, Datagram, Message, MessageType, Mode, Op, PoolConfig, ProxyConfig,
    Received, Server, ServerConfig, code,
};

/// splitmix64, the seeded generator used by the fuzz tests.
pub struct SplitMix64(pub u64);

impl SplitMix64 {
    pub fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    pub fn byte(&mut self) -> u8 {
        self.next().to_le_bytes()[0]
    }

    /// A value in `0..n` (`n` must be non-zero).
    pub fn below(&mut self, n: usize) -> usize {
        usize::try_from(self.next() % n as u64).unwrap()
    }
}

pub const SERVER_IP: Ipv4Addr = Ipv4Addr::new(192, 168, 1, 1);

pub fn boot_table() -> BootTable {
    BootTable {
        ipxe: None,
        rules: vec![
            ArchRule {
                archs: vec![Arch::INTEL_X86PC],
                tftp_file: Some("undionly.kpxe".into()),
                http_url: None,
                boot_server: None,
            },
            ArchRule {
                archs: vec![Arch::EFI_X86_64, Arch::EFI_BC],
                tftp_file: Some("snp.efi".into()),
                http_url: Some("http://192.168.1.1/boot/x64.efi".into()),
                boot_server: None,
            },
            ArchRule {
                archs: vec![Arch::EFI_IA32],
                tftp_file: Some("snp32.efi".into()),
                http_url: None,
                boot_server: None,
            },
            ArchRule {
                archs: vec![Arch(16)],
                tftp_file: None,
                http_url: Some("http://192.168.1.1/boot/x64http.efi".into()),
                boot_server: None,
            },
        ],
    }
}

pub fn pool(first: u8, last: u8) -> PoolConfig {
    PoolConfig {
        first: Ipv4Addr::new(192, 168, 1, first),
        last: Ipv4Addr::new(192, 168, 1, last),
        subnet_mask: Ipv4Addr::new(255, 255, 255, 0),
        routers: vec![Ipv4Addr::new(192, 168, 1, 254)],
        dns: vec![Ipv4Addr::new(192, 168, 1, 53)],
        lease_secs: 3600,
        offer_hold_secs: 60,
    }
}

pub fn full_server(first: u8, last: u8) -> Server {
    Server::new(ServerConfig {
        server_ip: SERVER_IP,
        next_server: SERVER_IP,
        mode: Mode::Full(pool(first, last)),
        boot: boot_table(),
        max_reply_len: 1472,
    })
    .unwrap()
}

pub fn proxy_server(proxy: ProxyConfig) -> Server {
    Server::new(ServerConfig {
        server_ip: SERVER_IP,
        next_server: SERVER_IP,
        mode: Mode::Proxy(proxy),
        boot: boot_table(),
        max_reply_len: 1472,
    })
    .unwrap()
}

pub fn mac(n: u8) -> [u8; 6] {
    [0x02, 0, 0, 0, 0, n]
}

/// A client message of type `mt` from `mac(n)`.
pub fn client(mt: MessageType, n: u8) -> Message {
    let mut m = Message::new(Op::Request);
    m.xid = 0x1000 + u32::from(n);
    m.chaddr[..6].copy_from_slice(&mac(n));
    m.options.set(code::MESSAGE_TYPE, [mt.to_u8()]);
    m
}

/// Make `m` look like a PXE (or HTTP) boot ROM of the given architecture.
pub fn as_boot_client(m: &mut Message, class: &str, arch: u16) {
    m.options.set(
        code::VENDOR_CLASS,
        format!("{class}:Arch:{arch:05}:UNDI:003016"),
    );
    m.options.set(code::CLIENT_ARCH, arch.to_be_bytes());
    m.options.set(code::CLIENT_NDI, [1, 3, 16]);
    let mut uuid = vec![0u8];
    uuid.extend(0xA0u8..0xB0);
    m.options.set(code::CLIENT_UUID, uuid);
}

pub fn pxe_client(mt: MessageType, n: u8, arch: u16) -> Message {
    let mut m = client(mt, n);
    as_boot_client(&mut m, "PXEClient", arch);
    m
}

pub fn from(_n: u8) -> SocketAddrV4 {
    SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 68)
}

/// Feed `m` to `s` as a datagram on `port` at time `now`.
pub fn send_at(
    s: &mut Server,
    m: &Message,
    src: SocketAddrV4,
    port: u16,
    now: u64,
) -> Vec<Datagram> {
    let bytes = m.encode(1472).unwrap();
    s.handle(&Received {
        data: &bytes,
        src,
        local_port: port,
        now,
    })
}

pub fn send(s: &mut Server, m: &Message) -> Vec<Datagram> {
    send_at(s, m, from(0), 67, 0)
}

pub fn only(mut v: Vec<Datagram>) -> (Datagram, Message) {
    assert_eq!(v.len(), 1, "expected exactly one reply, got {}", v.len());
    let d = v.pop().unwrap();
    let m = Message::decode(&d.payload).expect("reply decodes");
    (d, m)
}

pub fn text(m: &Message, c: u8) -> Option<String> {
    m.options
        .get(c)
        .map(|v| String::from_utf8(v.to_vec()).unwrap())
}

/// Run DISCOVER, REQUEST for client `n` and return the ACK.
pub fn acquire(s: &mut Server, n: u8, now: u64) -> Message {
    let (_, offer) = only(send_at(
        s,
        &client(MessageType::Discover, n),
        from(0),
        67,
        now,
    ));
    let mut req = client(MessageType::Request, n);
    req.options.set_ipv4(code::SERVER_ID, SERVER_IP);
    req.options.set_ipv4(code::REQUESTED_IP, offer.yiaddr);
    let (_, ack) = only(send_at(s, &req, from(0), 67, now));
    assert_eq!(ack.message_type(), Some(MessageType::Ack));
    ack
}

/// xorshift64* (Vigna), the seeded generator used by the hostile tests.
/// The state must not be zero.
pub struct Xorshift64(pub u64);

impl Xorshift64 {
    pub fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    pub fn byte(&mut self) -> u8 {
        self.next().to_le_bytes()[3]
    }

    /// A value in `0..n` (`n` must be non-zero).
    pub fn below(&mut self, n: usize) -> usize {
        usize::try_from(self.next() % n as u64).unwrap()
    }
}

/// Call `f` once for every single-bit flip of `seed`.
pub fn for_each_bit_flip(seed: &[u8], mut f: impl FnMut(&[u8])) {
    let mut b = seed.to_vec();
    for i in 0..b.len() {
        for bit in 0..8 {
            b[i] ^= 1 << bit;
            f(&b);
            b[i] ^= 1 << bit;
        }
    }
}

/// A BOOTREQUEST header (op 1, Ethernet, hlen 6) with the magic cookie and
/// `options` appended verbatim.
pub fn raw_v4(options: &[u8]) -> Vec<u8> {
    let mut b = vec![0u8; 240];
    b[0] = 1;
    b[1] = 1;
    b[2] = 6;
    b[236..240].copy_from_slice(&pxekit_dhcp::v4::MAGIC_COOKIE);
    b.extend_from_slice(options);
    b
}
