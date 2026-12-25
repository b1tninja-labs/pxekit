//! The lab server: sockets, threads and a clock around the sans-I/O cores.
//!
//! [`Server::start`] binds exactly the configured addresses and ports, then runs
//!
//! * a DHCP responder on the DHCP port and, in `ProxyDHCP` mode (the default), a boot-server
//!   responder on the proxy port (4011), both driven by `pxekit_dhcp::v4::Server`;
//! * a TFTP listener whose read transfers each get their own thread and their own ephemeral UDP
//!   port, driven by `tftpkit::ServerSession` against a real clock;
//! * an HTTP/1.1 listener, one thread per connection, driven by `pxekit_http::Session`.
//!
//! Everything is `std` blocking I/O on plain threads. Every UDP read has a short timeout and
//! every TCP read does too, so [`RunningServer::shutdown`] is prompt: it raises a flag, wakes the
//! accept loops, and joins each thread against a deadline.
//!
//! # Safety against hostile peers (`boot.hostile.amplify`, `srv.limits`)
//!
//! * A datagram whose source is unspecified, broadcast, multicast or port 0 is dropped.
//! * Each peer address has a token bucket per protocol family ([`RateLimiter`]); DHCP clients
//!   that have no address yet are keyed by hardware address. That key is the sender's choice, so
//!   all DISCOVERs, and all other requests from 0.0.0.0, also share one bucket each.
//! * A DHCP request with a non-zero `giaddr`, or a `DHCPv6` Relay-forward, is answered only when
//!   its source address is a configured relay ([`Config::relays`]); otherwise any host could aim
//!   the reply.
//! * A DHCP reply larger than [`AMPLIFY_FACTOR`] times its request is not sent. TFTP and HTTP
//!   answers to a bad request are small errors; TFTP DATA only follows a request that the
//!   session accepted and is paced by the client's ACKs.
//! * TFTP transfers, HTTP connections, request head size, idle time and total transfer time are
//!   capped by [`Limits`]; transfers and connections also per source address, an HTTP
//!   connection also by its age, and an unacknowledged TFTP transfer is sent at most twice.
//! * File names go through the sandbox of `tftpkit` for both file protocols.
//!
//! # Known limits
//!
//! * DHCP replies that the core addresses to a client's offered address (`yiaddr`) are sent as a
//!   broadcast instead: `std` cannot install the ARP entry such a unicast needs.
//! * A wildcard bind address gets TFTP and HTTP but no DHCP responder, because the responder
//!   must know which address to advertise ([`RunningServer::notes`] says so).
//! * IPv6 bind addresses get TFTP, HTTP and a stateless `DHCPv6` boot-options responder
//!   (`server/dhcp6.rs`). Without [`Config::interface`] it is unicast only: no multicast group is
//!   joined, so a client that sends to `ff02::1:2` is not heard. With it the responder joins that
//!   group on the interface and link-local binds carry it as their scope id. Reception on a real
//!   Hyper-V switch is unverified.
//! * A socket bound to a unicast address hears the group it joined on Windows, not on Linux. Other
//!   than on Windows, a receive socket bound to the group on that interface is added, and replies
//!   leave by the unicast socket. There is one such socket per port, so with several IPv6 bind
//!   addresses one of them answers the group (a startup note names it): the first that is neither
//!   link-local nor loopback, else the first link-local one. A program already holding the port on
//!   the wildcard or the group stops the start. Tried on Linux only, not on macOS or a BSD.
//! * Linux does not give a socket bound to a unicast address the datagrams sent to
//!   255.255.255.255, where a DISCOVER goes (Windows does). [`Config::broadcast_listen`] adds a
//!   receive socket on that address. `std` cannot tie it to an interface, so it hears every
//!   interface; it takes only messages with `ciaddr` and `giaddr` zero, whose replies are all
//!   limited broadcasts. Linux sends those, from a socket bound to an address, by that address's
//!   interface. A broadcast REQUEST from a rebinding client (`ciaddr` set) is therefore not heard.
//!   On Windows the interface a broadcast reply takes has not been tested.

mod common;
mod dhcp;
mod dhcp6;
mod files;
mod http;
mod tftp;

use std::net::{
    IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6, TcpListener, TcpStream, UdpSocket,
};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};
use std::{io, thread};

use pxekit_dhcp::v4::{self as dhcp_core, PoolConfig, ProxyConfig};

use self::common::Shared;
pub use self::dhcp::AMPLIFY_FACTOR;
use crate::config::{Config, Mode, Transport, bind_failure_message};
use crate::files::{DirFiles, LinkPolicy};
use crate::limits::{Clock, Gate, Limits, PeerGate, RateLimiter, SystemClock};
use crate::logging::PacketLog;

/// How long [`RunningServer::shutdown`] waits for threads before it detaches them.
pub const SHUTDOWN_DEADLINE: Duration = Duration::from_secs(5);

/// Settings with no configuration key yet. [`Server::start`] uses the defaults.
#[derive(Clone)]
pub struct ServerOptions {
    /// Per-transfer TFTP limits and defaults.
    pub tftp: tftpkit::ServerConfig,
    /// HTTP content-type policy and parser limits (the head size is overridden by
    /// [`Limits::max_http_head_bytes`]).
    pub http: pxekit_http::Config,
    /// The address pool for full DHCP mode; `None` derives one beside the bind address.
    pub pool: Option<PoolConfig>,
    /// The clock the rate limiters and the HTTP `Date` field use.
    pub clock: Arc<dyn Clock>,
    /// The port `DHCPv6` replies are sent to (546, RFC 9915 section 7.2); tests move it.
    pub dhcp6_client_port: u16,
    /// The port `DHCPv6` Relay-reply messages are sent to (547, the same section); tests move it.
    pub dhcp6_relay_port: u16,
}

impl Default for ServerOptions {
    fn default() -> Self {
        Self {
            tftp: tftpkit::ServerConfig::default(),
            http: pxekit_http::Config::default(),
            pool: None,
            clock: Arc::new(SystemClock),
            dhcp6_client_port: dhcp6::CLIENT_PORT,
            dhcp6_relay_port: dhcp6::RELAY_PORT,
        }
    }
}

/// The addresses actually bound, in bind order (port 0 in the configuration becomes the port the
/// operating system chose).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BoundAddrs {
    /// DHCP sockets (port 67 by default).
    pub dhcp: Vec<SocketAddr>,
    /// Receive-only DHCP broadcast sockets: Linux with [`Config::broadcast_listen`] only.
    pub dhcp_broadcast: Vec<SocketAddr>,
    /// `ProxyDHCP` boot-server sockets (port 4011 by default); empty in full DHCP mode.
    pub proxy: Vec<SocketAddr>,
    /// `DHCPv6` sockets (port 547 by default), one per specific IPv6 bind address.
    pub dhcp6: Vec<SocketAddr>,
    /// TFTP listeners.
    pub tftp: Vec<SocketAddr>,
    /// HTTP listeners.
    pub http: Vec<SocketAddr>,
}

/// What [`RunningServer::shutdown`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShutdownReport {
    /// Threads that exited and were joined.
    pub joined: usize,
    /// Threads still running at the deadline; they were left to finish on their own.
    pub detached: usize,
    /// How long shutdown took.
    pub elapsed: Duration,
}

/// Entry point.
#[derive(Debug, Clone, Copy)]
pub struct Server;

impl Server {
    /// Bind the configured addresses and start serving.
    ///
    /// Nothing is bound before this call and nothing outside `config.binds` is ever bound, except
    /// 255.255.255.255 on the DHCP port under [`Config::broadcast_listen`] and, other than on
    /// Windows, `ff02::1:2` on the `DHCPv6` port under [`Config::interface`]. Every
    /// socket is bound before any thread starts, so a failure leaves nothing running.
    ///
    /// # Errors
    ///
    /// The first bind that fails, with a message that names the service, address and port and
    /// the likely cause ([`bind_failure_message`]); or a root that cannot be opened.
    pub fn start(
        config: &Config,
        log: Arc<PacketLog>,
        limits: Limits,
    ) -> io::Result<RunningServer> {
        Self::start_with(config, log, limits, &ServerOptions::default())
    }

    /// [`Server::start`] with explicit [`ServerOptions`].
    ///
    /// # Errors
    ///
    /// As [`Server::start`].
    pub fn start_with(
        config: &Config,
        log: Arc<PacketLog>,
        limits: Limits,
        options: &ServerOptions,
    ) -> io::Result<RunningServer> {
        let files = DirFiles::new(&config.root, LinkPolicy::Refuse)?;
        let plan = Plan::bind(config, &limits)?;
        let shared = Shared::new(log, limits);
        let mut running = RunningServer {
            shared: Arc::clone(&shared),
            addrs: plan.addrs.clone(),
            notes: plan.notes.clone(),
            services: Vec::new(),
            wake: plan.http.iter().filter_map(|l| wake_addr(l).ok()).collect(),
            finished: false,
        };
        running.launch(plan, config, &files, options)?;
        Ok(running)
    }
}

/// Sockets bound but not yet serving.
struct Plan {
    addrs: BoundAddrs,
    notes: Vec<String>,
    /// The DHCP socket of an address and, on Linux when asked for, its broadcast receive socket.
    dhcp: Vec<(Ipv4Addr, UdpSocket, Option<UdpSocket>)>,
    proxy: Vec<(Ipv4Addr, UdpSocket)>,
    /// The `DHCPv6` socket of an address and, when it is the one that answers `ff02::1:2` and the
    /// system needs it, the receive socket bound to the group.
    dhcp6: Vec<(Ipv6Addr, UdpSocket, Option<UdpSocket>)>,
    tftp: Vec<UdpSocket>,
    http: Vec<TcpListener>,
}

fn bind_error(
    service: &str,
    transport: Transport,
    ip: IpAddr,
    port: u16,
    e: &io::Error,
) -> io::Error {
    io::Error::new(
        e.kind(),
        bind_failure_message(service, transport, ip, port, e),
    )
}

/// The socket address to bind: a link-local IPv6 address needs the interface index as its scope id.
fn bind_addr(ip: IpAddr, port: u16, interface: Option<u32>) -> SocketAddr {
    match (ip, interface) {
        (IpAddr::V6(v6), Some(scope)) if v6.is_unicast_link_local() => {
            SocketAddr::V6(SocketAddrV6::new(v6, port, 0, scope))
        }
        _ => SocketAddr::new(ip, port),
    }
}

fn bind_udp(
    service: &str,
    ip: IpAddr,
    port: u16,
    broadcast: bool,
    interface: Option<u32>,
) -> io::Result<UdpSocket> {
    let socket = UdpSocket::bind(bind_addr(ip, port, interface))
        .map_err(|e| bind_error(service, Transport::Udp, ip, port, &e))?;
    if broadcast {
        socket.set_broadcast(true)?;
    }
    Ok(socket)
}

impl Plan {
    fn bind(config: &Config, limits: &Limits) -> io::Result<Self> {
        let _ = limits;
        let mut plan = Self {
            addrs: BoundAddrs::default(),
            notes: Vec::new(),
            dhcp: Vec::new(),
            proxy: Vec::new(),
            dhcp6: Vec::new(),
            tftp: Vec::new(),
            http: Vec::new(),
        };
        let ports = &config.ports;
        let proxy_mode = matches!(config.mode, Mode::ProxyDhcp);
        for &ip in &config.binds {
            match ip {
                IpAddr::V4(v4) if !v4.is_unspecified() => {
                    let d = bind_udp("DHCP", ip, ports.dhcp, true, None)?;
                    let local = d.local_addr()?;
                    plan.addrs.dhcp.push(local);
                    let mut broadcast = None;
                    if cfg!(target_os = "linux") {
                        if config.broadcast_listen {
                            let all = IpAddr::V4(Ipv4Addr::BROADCAST);
                            let b = bind_udp("DHCP broadcast", all, local.port(), false, None)?;
                            plan.addrs.dhcp_broadcast.push(b.local_addr()?);
                            broadcast = Some(b);
                        } else {
                            plan.notes.push(format!(
                                "DHCP on {ip} will not hear broadcasts (DHCPDISCOVER) on Linux \
                                 without --broadcast-listen"
                            ));
                        }
                    }
                    plan.dhcp.push((v4, d, broadcast));
                    if proxy_mode {
                        let p = bind_udp("ProxyDHCP boot server", ip, ports.proxy, true, None)?;
                        plan.addrs.proxy.push(p.local_addr()?);
                        plan.proxy.push((v4, p));
                    }
                }
                IpAddr::V6(v6) if !v6.is_unspecified() => {
                    let d = bind_udp("DHCPv6", ip, ports.dhcp6, false, config.interface)?;
                    plan.addrs.dhcp6.push(d.local_addr()?);
                    match config.interface {
                        Some(index) => {
                            dhcp6::join_group(&d, index)?;
                            plan.notes.push(dhcp6::joined_note(v6, index));
                        }
                        None => plan
                            .notes
                            .push(dhcp6::MULTICAST_NOTE.replace("{ip}", &ip.to_string())),
                    }
                    if v6.is_unicast_link_local() {
                        plan.notes
                            .push(dhcp6::LINK_LOCAL_URL_NOTE.replace("{ip}", &ip.to_string()));
                    }
                    plan.dhcp6.push((v6, d, None));
                }
                IpAddr::V6(_) => plan.notes.push(format!(
                    "no DHCPv6 responder on {ip}: the boot URL needs a specific IPv6 address"
                )),
                IpAddr::V4(_) => plan.notes.push(format!(
                    "no DHCP responder on {ip}: the DHCPv4 responder needs a specific IPv4 \
                     address to advertise"
                )),
            }
            let t = bind_udp("TFTP", ip, ports.tftp, false, config.interface)?;
            plan.addrs.tftp.push(t.local_addr()?);
            plan.tftp.push(t);
            let h = TcpListener::bind(bind_addr(ip, ports.http, config.interface))
                .map_err(|e| bind_error("HTTP", Transport::Tcp, ip, ports.http, &e))?;
            plan.addrs.http.push(h.local_addr()?);
            plan.http.push(h);
        }
        // Windows gives the sockets that joined the group its datagrams; others need one bound
        // to the group.
        if !cfg!(windows) {
            if let Some(index) = config.interface {
                plan.bind_group_listeners(index)?;
            }
        }
        Ok(plan)
    }

    /// Bind a receive socket on `ff02::1:2` for each `DHCPv6` port: the system refuses a second
    /// one on the same group, port and interface, so one bind address answers for each.
    fn bind_group_listeners(&mut self, index: u32) -> io::Result<()> {
        // A link-local or loopback address makes a boot URL a client cannot use.
        let rank = |ip: Ipv6Addr| {
            if ip.is_loopback() {
                2
            } else {
                u8::from(ip.is_unicast_link_local())
            }
        };
        let mut order: Vec<usize> = (0..self.dhcp6.len()).collect();
        order.sort_by_key(|&i| rank(self.dhcp6[i].0));
        let mut ports = Vec::new();
        for i in order {
            // `addrs.dhcp6` and `dhcp6` are filled together.
            let port = self.addrs.dhcp6[i].port();
            if ports.contains(&port) {
                continue;
            }
            ports.push(port);
            let (ip, _, group) = &mut self.dhcp6[i];
            *group = Some(dhcp6::bind_group(port, index)?);
            self.notes.push(dhcp6::answers_group_note(*ip, port, index));
        }
        Ok(())
    }
}

/// A loopback address that reaches `listener` even when it is bound to a wildcard.
fn wake_addr(listener: &TcpListener) -> io::Result<SocketAddr> {
    let mut addr = listener.local_addr()?;
    if addr.ip().is_unspecified() {
        addr.set_ip(match addr.ip() {
            IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V6(_) => IpAddr::V6(std::net::Ipv6Addr::LOCALHOST),
        });
    }
    Ok(addr)
}

/// A pool beside `server`: a block of the last octet that does not contain the server itself.
fn derive_pool(server: Ipv4Addr, max_leases: usize) -> PoolConfig {
    let o = server.octets();
    let (start, span) = if (100..=199).contains(&o[3]) {
        (20u8, 80usize)
    } else {
        (100u8, 100usize)
    };
    let count = span.min(max_leases).max(1);
    let last = start.saturating_add(u8::try_from(count - 1).unwrap_or(u8::MAX));
    PoolConfig {
        first: Ipv4Addr::new(o[0], o[1], o[2], start),
        last: Ipv4Addr::new(o[0], o[1], o[2], last),
        subnet_mask: Ipv4Addr::new(255, 255, 255, 0),
        routers: Vec::new(),
        dns: Vec::new(),
        lease_secs: 3600,
        offer_hold_secs: 60,
    }
}

/// The `DHCPv4` responders: one per bound socket, and one more per broadcast socket.
fn dhcp_responders(
    shared: &Arc<Shared>,
    dhcp: Vec<(Ipv4Addr, UdpSocket, Option<UdpSocket>)>,
    proxy: Vec<(Ipv4Addr, UdpSocket)>,
    config: &Config,
    options: &ServerOptions,
    limiter: &Arc<RateLimiter>,
) -> io::Result<Vec<dhcp::Responder>> {
    let table = dhcp::boot_table(config);
    let answer_http = !config.http_boot_urls.is_empty();
    let new_core = |ip: Ipv4Addr| -> io::Result<dhcp_core::Server> {
        let mode = match &config.mode {
            Mode::ProxyDhcp => dhcp_core::Mode::Proxy(ProxyConfig {
                answer_http,
                menu: None,
            }),
            Mode::Dhcp { .. } => dhcp_core::Mode::Full(
                options
                    .pool
                    .clone()
                    .unwrap_or_else(|| derive_pool(ip, shared.limits.max_leases)),
            ),
        };
        dhcp_core::Server::new(dhcp_core::ServerConfig {
            server_ip: ip,
            next_server: ip,
            mode,
            boot: table.clone(),
            max_reply_len: 1472,
        })
        .map(|core| core.with_pxe_vendor_option(config.pxe_vendor_option))
        .and_then(|core| match &config.bootp_file {
            Some(file) => core.with_bootp(dhcp_core::BootpConfig {
                boot_file: file.name.replace('\\', "/"),
                automatic_addresses: config.bootp_addresses,
            }),
            None => Ok(core),
        })
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))
    };
    // Two keys: DISCOVERs, and the other requests from 0.0.0.0.
    let unaddressed = Arc::new(RateLimiter::new(
        Arc::clone(&options.clock),
        shared.limits.unaddressed_burst,
        shared.limits.unaddressed_per_sec,
        2,
    ));
    let mut responders = Vec::new();
    let proxy = proxy
        .into_iter()
        .map(|(ip, socket)| (dhcp_core::PROXY_PORT, ip, socket, None));
    let main = dhcp
        .into_iter()
        .map(|(ip, socket, b)| (dhcp::DHCP_SERVER_PORT, ip, socket, b));
    for (logical_port, ip, socket, broadcast) in main.chain(proxy) {
        let core = Arc::new(Mutex::new(new_core(ip)?));
        let responder = |socket, broadcast_rx| dhcp::Responder {
            shared: Arc::clone(shared),
            socket,
            broadcast_rx,
            core: Arc::clone(&core),
            logical_port,
            client_port: config.ports.dhcp_client,
            limiter: Arc::clone(limiter),
            relays: config.relays.clone(),
            bootp: config.bootp_file.is_some(),
            bootp_allocates: config.bootp_addresses,
            unaddressed: Arc::clone(&unaddressed),
        };
        // The broadcast socket only receives: its replies leave by the bound socket, and it
        // shares that socket's lease table.
        if let Some(rx) = broadcast {
            responders.push(responder(socket.try_clone()?, Some(rx)));
        }
        responders.push(responder(socket, None));
    }
    Ok(responders)
}

/// A server that is serving. Dropping it shuts it down.
pub struct RunningServer {
    shared: Arc<Shared>,
    addrs: BoundAddrs,
    notes: Vec<String>,
    services: Vec<JoinHandle<()>>,
    wake: Vec<SocketAddr>,
    finished: bool,
}

impl RunningServer {
    fn launch(
        &mut self,
        plan: Plan,
        config: &Config,
        files: &DirFiles,
        options: &ServerOptions,
    ) -> io::Result<()> {
        let shared = Arc::clone(&self.shared);
        let limits = shared.limits.clone();
        let limits = &limits;
        let dhcp_limiter = Arc::new(RateLimiter::from_limits(Arc::clone(&options.clock), limits));
        let tftp_limiter = Arc::new(RateLimiter::from_limits(Arc::clone(&options.clock), limits));
        let http_limiter = Arc::new(RateLimiter::from_limits(Arc::clone(&options.clock), limits));
        let responders = dhcp_responders(
            &shared,
            plan.dhcp,
            plan.proxy,
            config,
            options,
            &dhcp_limiter,
        )?;
        let dhcp6_limiter = Arc::new(RateLimiter::from_limits(Arc::clone(&options.clock), limits));
        for (ip, socket, group) in plan.dhcp6 {
            let responder = |socket| {
                dhcp6::Responder::new(
                    Arc::clone(&shared),
                    socket,
                    ip,
                    config,
                    (options.dhcp6_client_port, options.dhcp6_relay_port),
                    Arc::clone(&dhcp6_limiter),
                )
            };
            // The group socket only receives: its replies leave by the bound socket.
            if let Some(rx) = group {
                let r = responder(socket.try_clone()?)?.receiving_on(rx);
                self.service("pxeserve-dhcp6", move || r.run())?;
            }
            let r = responder(socket)?;
            self.service("pxeserve-dhcp6", move || r.run())?;
        }
        let mut http_cfg = options.http;
        http_cfg.limits.max_head = limits.max_http_head_bytes;
        http_cfg.limits.max_request_line = http_cfg
            .limits
            .max_request_line
            .min(limits.max_http_head_bytes);
        http_cfg.limits.max_header_line = http_cfg
            .limits
            .max_header_line
            .min(limits.max_http_head_bytes);
        let tftp_gate = Gate::new(limits.max_tftp_transfers);
        let http_gate = Gate::new(limits.max_http_connections);

        for r in responders {
            self.service("pxeserve-dhcp", move || r.run())?;
        }
        for socket in plan.tftp {
            let listener = tftp::Listener::new(
                Arc::clone(&shared),
                files.clone(),
                options.tftp.clone(),
                tftp_gate.clone(),
                Arc::clone(&tftp_limiter),
            );
            self.service("pxeserve-tftp", move || listener.run(&socket))?;
        }
        for socket in plan.http {
            let listener = http::Listener {
                shared: Arc::clone(&shared),
                files: files.clone(),
                session_cfg: http_cfg,
                clock: Arc::clone(&options.clock),
                gate: http_gate.clone(),
                limiter: Arc::clone(&http_limiter),
                refusals: Gate::new(8),
                refusal_peers: PeerGate::new(2),
            };
            self.service("pxeserve-http", move || listener.run(&socket))?;
        }
        Ok(())
    }

    fn service(&mut self, name: &str, f: impl FnOnce() + Send + 'static) -> io::Result<()> {
        let handle = thread::Builder::new().name(name.to_owned()).spawn(f)?;
        self.services.push(handle);
        Ok(())
    }

    /// The addresses actually bound.
    #[must_use]
    pub fn addrs(&self) -> &BoundAddrs {
        &self.addrs
    }

    /// Facts the operator should see at startup, such as a bind address that got no DHCP.
    #[must_use]
    pub fn notes(&self) -> &[String] {
        &self.notes
    }

    /// The packet log the server writes to.
    #[must_use]
    pub fn log(&self) -> &Arc<PacketLog> {
        &self.shared.log
    }

    /// Stop serving: abort transfers, close sockets, flush the log and join every thread, giving
    /// up on stragglers after [`SHUTDOWN_DEADLINE`].
    #[must_use]
    pub fn shutdown(mut self) -> ShutdownReport {
        self.stop(SHUTDOWN_DEADLINE)
    }

    /// [`RunningServer::shutdown`] with a chosen deadline.
    #[must_use]
    pub fn shutdown_within(mut self, deadline: Duration) -> ShutdownReport {
        self.stop(deadline)
    }

    fn stop(&mut self, deadline: Duration) -> ShutdownReport {
        let started = Instant::now();
        if self.finished {
            return ShutdownReport {
                joined: 0,
                detached: 0,
                elapsed: Duration::ZERO,
            };
        }
        self.finished = true;
        self.shared.request_stop();
        // A blocked accept only returns when something connects.
        for addr in &self.wake {
            let _ = TcpStream::connect_timeout(addr, Duration::from_millis(500));
        }
        let limit = started + deadline;
        let mut joined = 0;
        let mut detached = 0;
        let services = std::mem::take(&mut self.services);
        // Listeners first: once they are gone nothing spawns another worker.
        let (j, d) = join_all(services, limit);
        joined += j;
        detached += d;
        let (j, d) = join_all(self.shared.take_workers(), limit);
        joined += j;
        detached += d;
        self.shared.log.flush_all();
        ShutdownReport {
            joined,
            detached,
            elapsed: started.elapsed(),
        }
    }
}

impl Drop for RunningServer {
    fn drop(&mut self) {
        self.stop(Duration::from_secs(2));
    }
}

/// Join every handle that finishes before `limit`; return `(joined, left running)`.
fn join_all(mut handles: Vec<JoinHandle<()>>, limit: Instant) -> (usize, usize) {
    let total = handles.len();
    let mut joined = 0;
    while !handles.is_empty() {
        let (done, rest): (Vec<_>, Vec<_>) = handles.into_iter().partition(JoinHandle::is_finished);
        for h in done {
            let _ = h.join();
            joined += 1;
        }
        handles = rest;
        if handles.is_empty() || Instant::now() >= limit {
            break;
        }
        thread::sleep(Duration::from_millis(2));
    }
    (joined, total - joined)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pool_avoids_the_server_address() {
        let p = derive_pool(Ipv4Addr::new(10, 0, 0, 150), 1024);
        assert!(u32::from(p.first) > u32::from(Ipv4Addr::new(10, 0, 0, 19)));
        assert!(u32::from(p.last) < u32::from(Ipv4Addr::new(10, 0, 0, 100)));
        let q = derive_pool(Ipv4Addr::new(10, 0, 0, 1), 5);
        assert_eq!(q.first, Ipv4Addr::new(10, 0, 0, 100));
        assert_eq!(q.last, Ipv4Addr::new(10, 0, 0, 104));
    }

    #[test]
    fn link_local_binds_carry_the_interface_as_scope_id() {
        let scope =
            |ip: &str, interface: Option<u32>| match bind_addr(ip.parse().unwrap(), 547, interface)
            {
                SocketAddr::V6(v6) => v6.scope_id(),
                SocketAddr::V4(_) => panic!("not IPv6"),
            };
        assert_eq!(scope("fe80::1", Some(12)), 12);
        assert_eq!(scope("febf::1", Some(12)), 12);
        // Only fe80::/10 takes a scope; others and a missing interface leave it zero.
        assert_eq!(scope("fec0::1", Some(12)), 0);
        assert_eq!(scope("fd00::1", Some(12)), 0);
        assert_eq!(scope("fe80::1", None), 0);
        assert_eq!(
            bind_addr("10.0.0.1".parse().unwrap(), 69, Some(12)).port(),
            69
        );
    }

    #[test]
    fn amplification_bound() {
        assert!(dhcp::reply_allowed(300, 1200));
        assert!(!dhcp::reply_allowed(300, 1201));
        assert!(!dhcp::reply_allowed(0, 1));
    }

    #[test]
    fn sources_that_cannot_be_answered() {
        use common::bad_source;
        assert!(bad_source(IpAddr::V4(Ipv4Addr::UNSPECIFIED)));
        assert!(bad_source(IpAddr::V4(Ipv4Addr::BROADCAST)));
        assert!(bad_source(IpAddr::V4(Ipv4Addr::new(224, 0, 0, 1))));
        assert!(!bad_source(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 5))));
    }

    #[test]
    fn dhcp_destinations() {
        use pxekit_dhcp::v4::Datagram;
        use std::net::SocketAddrV4;
        let dg = |dst: SocketAddrV4, hw: bool| Datagram {
            dst,
            src_port: 67,
            dst_hw: hw.then(|| vec![1; 6]),
            payload: Vec::new(),
        };
        let b = SocketAddrV4::new(Ipv4Addr::BROADCAST, 68);
        assert_eq!(
            dhcp::real_destination(&dg(b, false), 1068),
            SocketAddrV4::new(Ipv4Addr::BROADCAST, 1068)
        );
        let y = SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 7), 68);
        assert_eq!(
            dhcp::real_destination(&dg(y, true), 68),
            SocketAddrV4::new(Ipv4Addr::BROADCAST, 68)
        );
        let relay = SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 7), 67);
        assert_eq!(dhcp::real_destination(&dg(relay, false), 1068), relay);
    }
}
