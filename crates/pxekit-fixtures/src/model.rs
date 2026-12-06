use std::net::SocketAddr;

/// Whether the bytes came off a wire or were built by hand from a specification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Provenance {
    /// Captured from a real guest. Never edited by hand.
    Real,
    /// Built from the specification; says nothing about what any real client sends.
    Synthetic,
    /// Captured from real firmware running under an emulator (QEMU with `EDK II` or `SeaBIOS` and `iPXE`), not
    /// from a Hyper-V guest. Real client bytes, but they say nothing about what Hyper-V sends, and the
    /// fixture carries no Hyper-V labels (`guest-generation` and `nic-type` stay `none`). Never edited by hand.
    Emulated,
}

/// The protocol of a packet's payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Proto {
    /// `DHCPv4` datagram payload (UDP 67/68/4011).
    Dhcp4,
    /// `DHCPv6` datagram payload (UDP 546/547).
    Dhcp6,
    /// TFTP datagram payload (UDP 69 and the transfer ports).
    Tftp,
    /// HTTP bytes of one TCP segment or one reassembled message.
    Http,
}

/// Which way a packet travelled, from the booting client's point of view.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    /// Client to server.
    ClientToServer,
    /// Server to client.
    ServerToClient,
}

/// The guest network adapter type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NicType {
    /// Hyper-V legacy (emulated) adapter, Generation 1.
    Legacy,
    /// Hyper-V synthetic adapter.
    Synthetic,
}

/// One packet payload with its capture metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Packet {
    /// Payload protocol.
    pub proto: Proto,
    /// Direction of travel.
    pub direction: Direction,
    /// Microseconds since the first packet of the capture (the first packet need not be 0).
    pub time_us: u64,
    /// Source address and port.
    pub src: SocketAddr,
    /// Destination address and port.
    pub dst: SocketAddr,
    /// The payload bytes above UDP or TCP. Never empty.
    pub data: Vec<u8>,
}

/// Exchange-level metadata, shared by every packet in the file.
///
/// `None` is written as `none`. A [`Provenance::Real`] fixture must fill every field except
/// `guest_generation`/`nic_type` combinations the capture genuinely lacks; see
/// `docs/fixtures.md`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Meta {
    /// A short identifier: lowercase letters, digits, `.`, `-`, `_`.
    pub name: String,
    /// Real or synthetic.
    pub provenance: Provenance,
    /// Capture date, `YYYY-MM-DD`.
    pub capture_date: Option<String>,
    /// Host OS build, as printed by the host (free text).
    pub host_os_build: Option<String>,
    /// Hyper-V guest generation, 1 or 2.
    pub guest_generation: Option<u8>,
    /// Guest firmware (free text, e.g. what the VM console reports).
    pub guest_firmware: Option<String>,
    /// Adapter type.
    pub nic_type: Option<NicType>,
    /// How this was obtained: tool and command for real, specification references for synthetic.
    /// At least one entry.
    pub sources: Vec<String>,
}

/// A complete fixture: metadata plus one or more packets in time order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fixture {
    /// Exchange metadata.
    pub meta: Meta,
    /// Packets, non-decreasing in `time_us`. At least one.
    pub packets: Vec<Packet>,
}
