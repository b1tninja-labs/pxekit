//! Simulated network-boot clients that run the full exchange against a real [`Server`](crate::server::Server).
//!
//! Three clients, each a [`SimClient`] with a [`Profile`]:
//!
//! * [`Profile::bios`]: BIOS PXE. DISCOVER (option 60 `PXEClient:Arch:00000:UNDI:...`, option 93
//!   architecture 0) to the DHCP port, the `ProxyDHCP` OFFER, a REQUEST to the boot-server port
//!   (4011 by default) naming the boot item, the ACK carrying the boot file, then a TFTP read of
//!   that file.
//! * [`Profile::uefi_x64`]: the same flow with architecture 7 (x64 UEFI).
//! * [`Profile::uefi_http`]: UEFI HTTP Boot. DISCOVER with an `HTTPClient:Arch:00016:...` class
//!   identifier and architecture 16 (x64 UEFI HTTP); the OFFER carries the boot URL; an HTTP GET
//!   of that URL's path returns the file. The exchange stops at the OFFER, as the lab server
//!   is a `ProxyDHCP` responder: there is no REQUEST/ACK pair to run.
//!
//! The architecture numbers are the constants of [`pxekit_dhcp::pxe::Arch`], which follow the IANA
//! Processor Architecture Types registry (7 is x64 UEFI, 16 is x64 UEFI HTTP), not the RFC 4578
//! table that erratum 4624 corrects.
//!
//! Every packet a client sends or receives is recorded in an [`Exchange`], which can be written
//! as a `pxekit-fixtures` fixture with provenance `synthetic` ([`Exchange::to_fixture`]).
//!
//! # What this does and does not show
//!
//! These clients are written from the specifications and from the server's own encoders. They
//! prove that `pxeserve`'s sockets, threads and log drive the sans-I/O cores end to end, and
//! that a boot file comes back byte for byte. They do **not** show what a Hyper-V Generation 1
//! or Generation 2 guest sends: no real capture exists (`hv.fixtures` is open), so every MAC,
//! UUID, UNDI version and option order here is a placeholder, and a transcript must never be
//! filed as a `real` fixture or used to claim firmware behaviour (`hv.arch-observed`).
//!
//! Loopback concessions: the clients bind a UDP socket on `127.0.0.1` before the server starts
//! so that [`Profile::ciaddr`] (127.0.0.1) can be sent and the core unicasts its reply to it;
//! a real client has no address yet and the server broadcasts. TFTP and HTTP go to the ports
//! the server actually bound ([`Targets`]), not to 69 and to the URL's port.

use std::error::Error;
use std::fmt;
use std::fs;
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpStream, UdpSocket};
use std::path::Path;
use std::time::{Duration, Instant};

use pxekit_dhcp::pxe::{
    Arch, BootItem, ClientKind, ClientUuid, Ndi, PxeVendorOptions, VendorClass, encode_arch_list,
    server_type,
};
use pxekit_dhcp::v4::{Message, MessageType, Op, code};
use pxekit_fixtures::{Fixture, Meta, Packet as FixturePacket, Provenance, WriteError, write};
use tftpkit::{ClientAction, ClientConfig, ClientEvent, ClientSession, Outcome, Packet};

use crate::server::BoundAddrs;
use crate::udp::recv_within;

pub use pxekit_fixtures::{Direction, Proto};

/// Which boot flow a client runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Flow {
    /// DISCOVER, OFFER, REQUEST to the boot-server port, ACK, TFTP read.
    Pxe,
    /// DISCOVER, OFFER carrying a URL, HTTP GET.
    HttpBoot,
}

/// Who the simulated client claims to be.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Profile {
    /// Short name, used for fixture names (`a-z 0-9 . - _`).
    pub name: &'static str,
    /// The flow to run.
    pub flow: Flow,
    /// The architecture sent in option 93 and in option 60.
    pub arch: Arch,
    /// Hardware address. Placeholder, locally administered.
    pub mac: [u8; 6],
    /// Client machine identifier (option 97). Placeholder counting pattern.
    pub uuid: ClientUuid,
    /// UNDI major and minor (option 94 and the option 60 string). Placeholder.
    pub undi: (u8, u8),
    /// The `ciaddr` sent; loopback so that the reply can be unicast to the client socket.
    pub ciaddr: Ipv4Addr,
    /// Transaction id.
    pub xid: u32,
}

impl Profile {
    fn with(name: &'static str, flow: Flow, arch: Arch, last_mac: u8, undi: (u8, u8)) -> Self {
        let mut uuid = [0u8; 16];
        for (i, b) in uuid.iter_mut().enumerate() {
            *b = u8::try_from(i).unwrap_or(0);
        }
        Self {
            name,
            flow,
            arch,
            mac: [0x02, 0x50, 0x58, 0x00, 0x00, last_mac],
            uuid: ClientUuid(uuid),
            undi,
            ciaddr: Ipv4Addr::LOCALHOST,
            xid: 0x5100_0000 | u32::from(last_mac),
        }
    }

    /// BIOS PXE: architecture [`Arch::INTEL_X86PC`] (0).
    #[must_use]
    pub fn bios() -> Self {
        Self::with("sim-bios-pxe", Flow::Pxe, Arch::INTEL_X86PC, 1, (2, 1))
    }

    /// UEFI x64 PXE: architecture [`Arch::EFI_X86_64`] (7).
    #[must_use]
    pub fn uefi_x64() -> Self {
        Self::with("sim-uefi-x64-pxe", Flow::Pxe, Arch::EFI_X86_64, 2, (3, 0))
    }

    /// UEFI HTTP Boot: architecture [`Arch::X64_UEFI_HTTP`] (16).
    #[must_use]
    pub fn uefi_http() -> Self {
        Self::with(
            "sim-uefi-http-boot",
            Flow::HttpBoot,
            Arch::X64_UEFI_HTTP,
            3,
            (3, 0),
        )
    }

    /// The same profile with another architecture (for example one the server has no file for).
    #[must_use]
    pub fn with_arch(mut self, arch: Arch) -> Self {
        self.arch = arch;
        self
    }

    fn class(&self) -> String {
        VendorClass {
            kind: match self.flow {
                Flow::Pxe => ClientKind::Pxe,
                Flow::HttpBoot => ClientKind::Http,
            },
            arch: Some(self.arch),
            undi: Some(self.undi),
        }
        .to_client_string()
    }
}

/// Where the server's sockets are.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Targets {
    /// DHCP socket.
    pub dhcp: SocketAddr,
    /// `ProxyDHCP` boot-server socket.
    pub proxy: SocketAddr,
    /// TFTP listener.
    pub tftp: SocketAddr,
    /// HTTP listener.
    pub http: SocketAddr,
}

impl Targets {
    /// The first of each kind of socket in `addrs`; `None` when one kind is missing (for example
    /// no proxy socket in full DHCP mode).
    #[must_use]
    pub fn from_addrs(addrs: &BoundAddrs) -> Option<Self> {
        Some(Self {
            dhcp: *addrs.dhcp.first()?,
            proxy: *addrs.proxy.first()?,
            tftp: *addrs.tftp.first()?,
            http: *addrs.http.first()?,
        })
    }
}

/// Why a simulated boot failed.
#[derive(Debug)]
pub enum SimError {
    /// A socket failed.
    Io(io::Error),
    /// The server did not answer; the string says which step was waiting.
    NoReply(&'static str),
    /// The server answered with something the flow cannot continue from.
    Protocol(String),
    /// The TFTP transfer did not complete.
    Tftp(Outcome),
    /// The HTTP server answered with a status other than 200.
    HttpStatus(u16),
}

impl fmt::Display for SimError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "socket error: {e}"),
            Self::NoReply(step) => write!(f, "no reply while waiting for {step}"),
            Self::Protocol(s) => write!(f, "unexpected answer: {s}"),
            Self::Tftp(o) => write!(f, "TFTP transfer ended with {o:?}"),
            Self::HttpStatus(s) => write!(f, "HTTP status {s}"),
        }
    }
}

impl Error for SimError {}

impl From<io::Error> for SimError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

fn protocol(s: impl Into<String>) -> SimError {
    SimError::Protocol(s.into())
}

/// One recorded packet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    /// What the payload is.
    pub proto: Proto,
    /// Which way it went.
    pub direction: Direction,
    /// Time since the exchange began.
    pub at: Duration,
    /// Source.
    pub src: SocketAddr,
    /// Destination.
    pub dst: SocketAddr,
    /// The payload above UDP or TCP.
    pub data: Vec<u8>,
}

/// The transcript of one simulated boot: every packet, in order.
#[derive(Debug, Clone)]
pub struct Exchange {
    started: Instant,
    frames: Vec<Frame>,
}

impl Default for Exchange {
    fn default() -> Self {
        Self::new()
    }
}

impl Exchange {
    /// An empty transcript whose clock starts now.
    #[must_use]
    pub fn new() -> Self {
        Self {
            started: Instant::now(),
            frames: Vec::new(),
        }
    }

    fn record(
        &mut self,
        proto: Proto,
        direction: Direction,
        src: SocketAddr,
        dst: SocketAddr,
        data: &[u8],
    ) {
        if data.is_empty() {
            return;
        }
        self.frames.push(Frame {
            proto,
            direction,
            at: self.started.elapsed(),
            src,
            dst,
            data: data.to_vec(),
        });
    }

    /// Every frame, in order.
    #[must_use]
    pub fn frames(&self) -> &[Frame] {
        &self.frames
    }

    /// How many frames of `proto` went in `direction`.
    #[must_use]
    pub fn count(&self, proto: Proto, direction: Direction) -> usize {
        self.frames
            .iter()
            .filter(|f| f.proto == proto && f.direction == direction)
            .count()
    }

    /// The transcript as a fixture with provenance `synthetic`: every capture field `none`, and
    /// a first `source:` line that says nothing here was observed on a real guest.
    ///
    /// Times are re-based so the first packet is at 0.
    #[must_use]
    pub fn to_fixture(&self, name: &str, note: &str) -> Fixture {
        let base = self.frames.first().map_or(Duration::ZERO, |f| f.at);
        Fixture {
            meta: Meta {
                name: name.to_owned(),
                provenance: Provenance::Synthetic,
                capture_date: None,
                host_os_build: None,
                guest_generation: None,
                guest_firmware: None,
                nic_type: None,
                sources: vec![
                    "SYNTHETIC: recorded from a simulated client in pxeserve::simclient against a \
                     loopback pxeserve; every value is a placeholder and none was observed on a \
                     Hyper-V guest"
                        .to_owned(),
                    note.to_owned(),
                ],
            },
            packets: self
                .frames
                .iter()
                .map(|f| FixturePacket {
                    proto: f.proto,
                    direction: f.direction,
                    time_us: u64::try_from(f.at.saturating_sub(base).as_micros())
                        .unwrap_or(u64::MAX),
                    src: f.src,
                    dst: f.dst,
                    data: f.data.clone(),
                })
                .collect(),
        }
    }

    /// The fixture text of [`Exchange::to_fixture`].
    ///
    /// # Errors
    ///
    /// The writer's refusal: an empty transcript, more than the fixture format's packet limit,
    /// or a name or note it rejects.
    pub fn to_fixture_text(&self, name: &str, note: &str) -> Result<String, WriteError> {
        write(&self.to_fixture(name, note))
    }

    /// Write the fixture text to `path`.
    ///
    /// # Errors
    ///
    /// A writer refusal (as an `InvalidData` error) or the file system's error.
    pub fn write_fixture(&self, path: &Path, name: &str, note: &str) -> io::Result<()> {
        let text = self
            .to_fixture_text(name, note)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
        fs::write(path, text)
    }
}

/// What a completed boot produced.
#[derive(Debug, Clone)]
pub struct Booted {
    /// The flow that ran.
    pub flow: Flow,
    /// The boot file name (TFTP) or URL (HTTP Boot) the server named.
    pub boot_file: String,
    /// The bytes downloaded.
    pub bytes: Vec<u8>,
    /// The OFFER.
    pub offer: Message,
    /// The boot-server ACK ([`Flow::Pxe`] only).
    pub ack: Option<Message>,
    /// The `Content-Length` the HTTP server announced ([`Flow::HttpBoot`] only).
    pub content_length: Option<usize>,
}

/// A simulated booting client with its own transcript.
#[derive(Debug)]
pub struct SimClient {
    profile: Profile,
    socket: UdpSocket,
    exchange: Exchange,
    timeout: Duration,
    tftp_blksize: Option<u16>,
}

/// Biggest DHCP message the clients encode (the minimum every host must accept, RFC 2131).
const DHCP_MAX: usize = 576;
/// What the clients tell the server they can receive in option 57.
const MAX_MESSAGE_SIZE: u16 = 1472;

impl SimClient {
    /// A client for `profile`, with a UDP socket bound on `127.0.0.1` and an OS-chosen port.
    ///
    /// # Errors
    ///
    /// The bind.
    pub fn new(profile: Profile) -> io::Result<Self> {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
        Ok(Self {
            profile,
            socket,
            exchange: Exchange::new(),
            timeout: Duration::from_secs(20),
            tftp_blksize: None,
        })
    }

    /// [`Profile::bios`].
    ///
    /// # Errors
    ///
    /// The bind.
    pub fn bios() -> io::Result<Self> {
        Self::new(Profile::bios())
    }

    /// [`Profile::uefi_x64`].
    ///
    /// # Errors
    ///
    /// The bind.
    pub fn uefi_x64() -> io::Result<Self> {
        Self::new(Profile::uefi_x64())
    }

    /// [`Profile::uefi_http`].
    ///
    /// # Errors
    ///
    /// The bind.
    pub fn uefi_http() -> io::Result<Self> {
        Self::new(Profile::uefi_http())
    }

    /// The port of the client's DHCP socket. Set `config.ports.dhcp_client` to this before the
    /// server starts: the server sends replies to that port instead of 68.
    ///
    /// # Panics
    ///
    /// Never in practice: a bound socket has a local address.
    #[must_use]
    pub fn dhcp_client_port(&self) -> u16 {
        self.socket.local_addr().expect("bound socket").port()
    }

    /// The longest the client waits for any one reply and for a whole transfer (default 20 s).
    #[must_use]
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Ask for this TFTP `blksize` (the option negotiation of RFC 2348). Default: no options.
    #[must_use]
    pub fn with_tftp_blksize(mut self, blksize: u16) -> Self {
        self.tftp_blksize = Some(blksize);
        self
    }

    /// The profile.
    #[must_use]
    pub fn profile(&self) -> &Profile {
        &self.profile
    }

    /// The transcript so far.
    #[must_use]
    pub fn exchange(&self) -> &Exchange {
        &self.exchange
    }

    /// Give up the client and keep its transcript.
    #[must_use]
    pub fn into_exchange(self) -> Exchange {
        self.exchange
    }

    /// Run the whole flow for this client's profile.
    ///
    /// # Errors
    ///
    /// [`SimError::NoReply`] when the server stays silent (for an architecture it has no file
    /// for, this is the documented behaviour); [`SimError::Protocol`] when an answer is not what
    /// a client can continue from; [`SimError::Tftp`] and [`SimError::HttpStatus`] when the
    /// download fails.
    pub fn boot(&mut self, targets: &Targets) -> Result<Booted, SimError> {
        let offer = self.discover(targets.dhcp)?;
        match self.profile.flow {
            Flow::Pxe => {
                let ack = self.boot_server_request(targets.proxy, &offer)?;
                let name = boot_file_of(&ack).ok_or_else(|| {
                    protocol("the ACK names no boot file (option 67 and file empty)")
                })?;
                if ack.siaddr != ip4(targets.tftp)? {
                    return Err(protocol(format!(
                        "the ACK's next server is {}, not the TFTP listener {}",
                        ack.siaddr, targets.tftp
                    )));
                }
                let bytes = self.tftp_get(targets.tftp, &name)?;
                Ok(Booted {
                    flow: Flow::Pxe,
                    boot_file: name,
                    bytes,
                    offer,
                    ack: Some(ack),
                    content_length: None,
                })
            }
            Flow::HttpBoot => {
                let url = boot_file_of(&offer)
                    .ok_or_else(|| protocol("the OFFER carries no boot URL"))?;
                let (bytes, content_length) = self.http_get(targets.http, &url)?;
                Ok(Booted {
                    flow: Flow::HttpBoot,
                    boot_file: url,
                    bytes,
                    offer,
                    ack: None,
                    content_length: Some(content_length),
                })
            }
        }
    }

    fn base_message(&self, kind: MessageType) -> Message {
        let p = &self.profile;
        let mut m = Message::new(Op::Request);
        m.xid = p.xid;
        m.chaddr[..6].copy_from_slice(&p.mac);
        m.ciaddr = p.ciaddr;
        m.options.set(code::MESSAGE_TYPE, [kind.to_u8()]);
        m.options
            .set(code::MAX_MESSAGE_SIZE, MAX_MESSAGE_SIZE.to_be_bytes());
        let wanted: &[u8] = match p.flow {
            // Intel PXE 2.1 Table 2-1: 1, 3, 43, 60 and 128 to 135 at least.
            Flow::Pxe => &[1, 3, 43, 60, 128, 129, 130, 131, 132, 133, 134, 135],
            Flow::HttpBoot => &[1, 3, 6, 60, 67],
        };
        m.options.set(code::PARAM_REQUEST_LIST, wanted);
        m.options.set(code::VENDOR_CLASS, p.class().into_bytes());
        m.options
            .set(code::CLIENT_ARCH, encode_arch_list(&[p.arch]));
        m.options.set(
            code::CLIENT_NDI,
            Ndi {
                kind: 1,
                major: p.undi.0,
                minor: p.undi.1,
            }
            .to_bytes(),
        );
        m.options.set(code::CLIENT_UUID, p.uuid.to_bytes());
        m
    }

    /// Send the DISCOVER to `dhcp` and wait for the OFFER.
    ///
    /// # Errors
    ///
    /// See [`SimClient::boot`].
    pub fn discover(&mut self, dhcp: SocketAddr) -> Result<Message, SimError> {
        let discover = self.base_message(MessageType::Discover);
        self.send_dhcp(&discover, dhcp)?;
        let offer = self.recv_dhcp("the OFFER")?;
        if offer.message_type() != Some(MessageType::Offer) {
            return Err(protocol(format!(
                "expected an OFFER, got {:?}",
                offer.message_type()
            )));
        }
        let expect = match self.profile.flow {
            Flow::Pxe => ClientKind::Pxe,
            Flow::HttpBoot => ClientKind::Http,
        };
        let class = offer.options.get(code::VENDOR_CLASS).unwrap_or_default();
        if class != expect.class_str().as_bytes() {
            return Err(protocol(format!(
                "OFFER class identifier is {:?}, expected {:?}",
                String::from_utf8_lossy(class),
                expect.class_str()
            )));
        }
        if self.profile.flow == Flow::Pxe && !offer.yiaddr.is_unspecified() {
            return Err(protocol(format!(
                "a ProxyDHCP OFFER must not assign an address, got {}",
                offer.yiaddr
            )));
        }
        Ok(offer)
    }

    /// Send the REQUEST that names the boot item to the boot-server socket and wait for the ACK.
    ///
    /// # Errors
    ///
    /// See [`SimClient::boot`].
    pub fn boot_server_request(
        &mut self,
        proxy: SocketAddr,
        offer: &Message,
    ) -> Result<Message, SimError> {
        let mut request = self.base_message(MessageType::Request);
        if let Some(id) = offer.options.get(code::SERVER_ID) {
            request.options.set(code::SERVER_ID, id);
        }
        // The boot item the offer chose, else the bootstrap at layer 0 (Intel PXE 2.1 Table 2-1).
        let item = offer
            .options
            .get(code::VENDOR_SPECIFIC)
            .and_then(|v| PxeVendorOptions::decode(v).ok())
            .and_then(|v| v.boot_item)
            .unwrap_or(BootItem {
                kind: server_type::PXE_BOOTSTRAP,
                layer: 0,
            });
        let vendor = PxeVendorOptions {
            boot_item: Some(item),
            ..PxeVendorOptions::default()
        };
        let encoded = vendor
            .encode()
            .map_err(|e| protocol(format!("cannot encode the boot item: {e}")))?;
        request.options.set(code::VENDOR_SPECIFIC, encoded);
        self.send_dhcp(&request, proxy)?;
        let ack = self.recv_dhcp("the boot-server ACK")?;
        if ack.message_type() != Some(MessageType::Ack) {
            return Err(protocol(format!(
                "expected an ACK, got {:?}",
                ack.message_type()
            )));
        }
        Ok(ack)
    }

    fn local(&self) -> io::Result<SocketAddr> {
        self.socket.local_addr()
    }

    fn send_dhcp(&mut self, message: &Message, to: SocketAddr) -> Result<(), SimError> {
        let wire = message
            .encode(DHCP_MAX)
            .map_err(|e| protocol(format!("cannot encode the request: {e}")))?;
        self.socket.send_to(&wire, to)?;
        let src = self.local()?;
        self.exchange
            .record(Proto::Dhcp4, Direction::ClientToServer, src, to, &wire);
        Ok(())
    }

    fn recv_dhcp(&mut self, step: &'static str) -> Result<Message, SimError> {
        let end = Instant::now() + self.timeout;
        let mut buf = vec![0u8; 2048];
        loop {
            let left = end.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(SimError::NoReply(step));
            }
            let (n, from) = match recv_within(&self.socket, &mut buf, left) {
                Ok(x) => x,
                Err(e) if is_timeout(&e) => return Err(SimError::NoReply(step)),
                Err(e) if e.kind() == io::ErrorKind::ConnectionReset => continue,
                Err(e) => return Err(e.into()),
            };
            let dst = self.local()?;
            self.exchange.record(
                Proto::Dhcp4,
                Direction::ServerToClient,
                from,
                dst,
                &buf[..n],
            );
            // A datagram that is not a reply to this transaction is somebody else's.
            if let Ok(m) = Message::decode(&buf[..n]) {
                if m.op == Op::Reply && m.xid == self.profile.xid {
                    return Ok(m);
                }
            }
        }
    }

    fn tftp_get(&mut self, server: SocketAddr, name: &str) -> Result<Vec<u8>, SimError> {
        let sock = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
        let local = sock.local_addr()?;
        let mut cfg = ClientConfig::new(name);
        cfg.blksize = self.tftp_blksize;
        let (mut session, mut pending) = ClientSession::start(cfg, server);
        let mut data = Vec::new();
        let mut timer: Option<Instant> = None;
        let overall = Instant::now() + self.timeout;
        let mut buf = vec![0u8; 70_000];
        loop {
            let mut finished = None;
            for action in pending.drain(..) {
                match action {
                    ClientAction::Send { to, packet } => {
                        let wire = packet
                            .encode()
                            .map_err(|e| protocol(format!("cannot encode a TFTP packet: {e}")))?;
                        sock.send_to(&wire, to)?;
                        self.exchange.record(
                            Proto::Tftp,
                            Direction::ClientToServer,
                            local,
                            to,
                            &wire,
                        );
                    }
                    ClientAction::SetTimer(d) => timer = Some(Instant::now() + d),
                    ClientAction::Deliver { offset, data: d } => {
                        if usize::try_from(offset).ok() != Some(data.len()) {
                            return Err(protocol("TFTP data arrived out of order"));
                        }
                        data.extend_from_slice(&d);
                    }
                    ClientAction::Finish(o) => finished = Some(o),
                }
            }
            if let Some(outcome) = finished {
                return if outcome == Outcome::Completed {
                    Ok(data)
                } else {
                    Err(SimError::Tftp(outcome))
                };
            }
            if Instant::now() >= overall {
                return Err(SimError::NoReply("the TFTP transfer"));
            }
            let event = match recv_within(&sock, &mut buf, Duration::from_millis(100)) {
                Ok((n, from)) => {
                    self.exchange.record(
                        Proto::Tftp,
                        Direction::ServerToClient,
                        from,
                        local,
                        &buf[..n],
                    );
                    match Packet::decode(&buf[..n]) {
                        Ok(packet) => ClientEvent::Packet { from, packet },
                        Err(error) => ClientEvent::Malformed {
                            from,
                            error,
                            was_error: tftpkit::packet::is_error_datagram(&buf[..n]),
                        },
                    }
                }
                Err(e) if is_timeout(&e) => {
                    if timer.is_some_and(|t| Instant::now() >= t) {
                        timer = None;
                        ClientEvent::Timeout
                    } else {
                        continue;
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::ConnectionReset => continue,
                Err(e) => return Err(e.into()),
            };
            pending = session.handle(event);
        }
    }

    /// GET the path of `url` from `server` (the address the HTTP listener really bound; the
    /// URL's own host and port are only used for the `Host` header).
    fn http_get(&mut self, server: SocketAddr, url: &str) -> Result<(Vec<u8>, usize), SimError> {
        let (authority, path) = split_http_url(url)?;
        let mut stream = TcpStream::connect_timeout(&server, self.timeout)?;
        stream.set_read_timeout(Some(self.timeout))?;
        let local = stream.local_addr()?;
        let request =
            format!("GET {path} HTTP/1.1\r\nHost: {authority}\r\nConnection: close\r\n\r\n");
        stream.write_all(request.as_bytes())?;
        self.exchange.record(
            Proto::Http,
            Direction::ClientToServer,
            local,
            server,
            request.as_bytes(),
        );
        let end = Instant::now() + self.timeout;
        let mut raw = Vec::new();
        let mut buf = vec![0u8; 16 * 1024];
        let mut head: Option<(usize, usize)> = None; // (head length, content length)
        loop {
            if let Some((head_len, content_len)) = head {
                // Subtract rather than add: the announced length can be anything up to
                // `usize::MAX`.
                if raw.len() - head_len >= content_len {
                    let body = raw[head_len..head_len + content_len].to_vec();
                    return Ok((body, content_len));
                }
            }
            if Instant::now() >= end {
                return Err(SimError::NoReply("the HTTP response"));
            }
            let n = match stream.read(&mut buf) {
                Ok(0) => return Err(protocol("the connection closed before the body ended")),
                Ok(n) => n,
                Err(e) if is_timeout(&e) => return Err(SimError::NoReply("the HTTP response")),
                Err(e) => return Err(e.into()),
            };
            self.exchange.record(
                Proto::Http,
                Direction::ServerToClient,
                server,
                local,
                &buf[..n],
            );
            raw.extend_from_slice(&buf[..n]);
            if head.is_none() {
                if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                    head = Some(parse_head(&raw[..pos], pos + 4)?);
                }
            }
        }
    }
}

/// `(head length, content length)` of a response head (without the blank line), or the error
/// for a status other than 200 or a missing `Content-Length`.
fn parse_head(head: &[u8], head_len: usize) -> Result<(usize, usize), SimError> {
    let text = String::from_utf8_lossy(head);
    let mut lines = text.split("\r\n");
    let status: u16 = lines
        .next()
        .and_then(|l| l.split(' ').nth(1))
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| protocol("malformed HTTP status line"))?;
    if status != 200 {
        return Err(SimError::HttpStatus(status));
    }
    let length = lines
        .filter_map(|l| l.split_once(':'))
        .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
        .and_then(|(_, v)| v.trim().parse().ok())
        .ok_or_else(|| protocol("the response has no usable Content-Length"))?;
    Ok((head_len, length))
}

/// `(authority, path)` of an absolute `http://` URL. No query or fragment handling: the lab URLs
/// have none.
fn split_http_url(url: &str) -> Result<(&str, &str), SimError> {
    let rest = url
        .get(..7)
        .filter(|p| p.eq_ignore_ascii_case("http://"))
        .and_then(|_| url.get(7..))
        .ok_or_else(|| protocol(format!("boot URL {url:?} is not an http:// URL")))?;
    let (authority, path) = match rest.find('/') {
        Some(i) => rest.split_at(i),
        None => (rest, "/"),
    };
    if authority.is_empty() {
        return Err(protocol(format!("boot URL {url:?} has no host")));
    }
    Ok((authority, path))
}

fn boot_file_of(m: &Message) -> Option<String> {
    let name = m
        .options
        .get(code::BOOTFILE_NAME)
        .map(<[u8]>::to_vec)
        .filter(|v| !v.is_empty())
        .or_else(|| Some(m.file.clone()).filter(|v| !v.is_empty()))?;
    Some(String::from_utf8_lossy(&name).into_owned())
}

fn ip4(addr: SocketAddr) -> Result<Ipv4Addr, SimError> {
    match addr {
        SocketAddr::V4(a) => Ok(*a.ip()),
        SocketAddr::V6(_) => Err(protocol("the TFTP listener is not an IPv4 address")),
    }
}

fn is_timeout(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn url_split() {
        assert_eq!(
            split_http_url("http://127.0.0.1/boot/x.efi").unwrap(),
            ("127.0.0.1", "/boot/x.efi")
        );
        assert_eq!(split_http_url("HTTP://h:8080").unwrap(), ("h:8080", "/"));
        assert!(split_http_url("https://h/x").is_err());
        assert!(split_http_url("http:///x").is_err());
        assert!(split_http_url("htt").is_err());
    }

    #[test]
    fn head_parsing() {
        let h = b"HTTP/1.1 200 OK\r\nContent-Length: 12\r\nX: y";
        assert_eq!(parse_head(h, 40).unwrap(), (40, 12));
        assert!(matches!(
            parse_head(b"HTTP/1.1 404 Not Found\r\nContent-Length: 1", 1),
            Err(SimError::HttpStatus(404))
        ));
        assert!(parse_head(b"HTTP/1.1 200 OK", 1).is_err());
    }

    #[test]
    fn a_huge_content_length_is_an_error_not_a_panic() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let server = listener.local_addr().unwrap();
        let answer = std::thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let _ = s.read(&mut [0u8; 1024]);
            let head = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\nx", usize::MAX);
            s.write_all(head.as_bytes()).unwrap();
        });
        let mut client = SimClient::uefi_http().unwrap();
        let got = client.http_get(server, "http://127.0.0.1/x");
        answer.join().unwrap();
        assert!(matches!(got, Err(SimError::Protocol(_))), "{got:?}");
    }

    #[test]
    fn class_strings_follow_the_profile() {
        assert_eq!(Profile::bios().class(), "PXEClient:Arch:00000:UNDI:002001");
        assert_eq!(
            Profile::uefi_x64().class(),
            "PXEClient:Arch:00007:UNDI:003000"
        );
        assert_eq!(
            Profile::uefi_http().class(),
            "HTTPClient:Arch:00016:UNDI:003000"
        );
    }
}
