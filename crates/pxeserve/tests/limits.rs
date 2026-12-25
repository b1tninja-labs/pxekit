//! Integration tests for limits, the gate and the rate limiter.

use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;

use pxeserve::limits::{Gate, Limits, LimitsError, ManualClock, PeerGate, RateLimiter};

fn pairs(v: &[(&str, &str)]) -> Vec<(String, String)> {
    v.iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect()
}

fn ip(n: u32) -> IpAddr {
    IpAddr::from(std::net::Ipv4Addr::from(0x0a00_0000 + n))
}

#[test]
fn defaults_and_builders() {
    let d = Limits::default();
    assert_eq!(d.max_tftp_transfers, 16);
    assert_eq!(d.max_http_connections, 32);
    assert_eq!(d.max_http_head_bytes, 8192);
    assert_eq!(d.idle_timeout, Duration::from_secs(30));
    assert_eq!(d.total_transfer_time, Duration::from_secs(300));
    assert_eq!(d.max_leases, 1024);
    assert_eq!((d.unaddressed_burst, d.unaddressed_per_sec), (16, 1));
    let l = Limits::default()
        .with_max_tftp_transfers(1)
        .with_max_http_connections(2)
        .with_max_http_head_bytes(3)
        .with_idle_timeout(Duration::from_secs(4))
        .with_total_transfer_time(Duration::from_secs(5))
        .with_max_leases(6)
        .with_rate_burst(7)
        .with_rate_per_sec(8)
        .with_rate_table_entries(9)
        .with_unaddressed_burst(10)
        .with_unaddressed_per_sec(11);
    assert_eq!((l.unaddressed_burst, l.unaddressed_per_sec), (10, 11));
    assert_eq!(
        (
            l.max_tftp_transfers,
            l.max_http_connections,
            l.max_http_head_bytes,
            l.max_leases
        ),
        (1, 2, 3, 6)
    );
    assert_eq!(
        (l.idle_timeout.as_secs(), l.total_transfer_time.as_secs()),
        (4, 5)
    );
    assert_eq!(
        (l.rate_burst, l.rate_per_sec, l.rate_table_entries),
        (7, 8, 9)
    );
}

#[test]
fn parse_every_key() {
    let l = Limits::from_pairs(&pairs(&[
        ("max_tftp_transfers", "3"),
        ("max_http_connections", "4"),
        ("max_http_head_bytes", "4096"),
        ("idle_timeout_secs", "10"),
        ("total_transfer_secs", "60"),
        ("max_leases", "50"),
        ("rate_burst", "5"),
        ("rate_per_sec", "0"),
        ("rate_table_entries", "100"),
        ("unaddressed_burst", "6"),
        ("unaddressed_per_sec", "0"),
    ]))
    .unwrap();
    let want = Limits::default()
        .with_max_tftp_transfers(3)
        .with_max_http_connections(4)
        .with_max_http_head_bytes(4096)
        .with_idle_timeout(Duration::from_secs(10))
        .with_total_transfer_time(Duration::from_secs(60))
        .with_max_leases(50)
        .with_rate_burst(5)
        .with_rate_per_sec(0)
        .with_rate_table_entries(100)
        .with_unaddressed_burst(6)
        .with_unaddressed_per_sec(0);
    assert_eq!(l, want);
    assert_eq!(Limits::from_pairs(&[]).unwrap(), Limits::default());
    assert_eq!(
        Limits::from_pairs(&pairs(&[(" max_leases ", " 7 ")]))
            .unwrap()
            .max_leases,
        7
    );
}

#[test]
fn parse_errors_name_the_key() {
    let unknown = Limits::from_pairs(&pairs(&[("max_lease", "1")])).unwrap_err();
    assert_eq!(unknown, LimitsError::UnknownKey("max_lease".into()));
    assert!(unknown.to_string().contains("max_lease"));

    for (key, bad) in [
        ("max_leases", "0"),
        ("max_leases", "-1"),
        ("max_leases", "+5"),
        ("max_leases", "1.5"),
        ("max_leases", ""),
        ("max_leases", "ten"),
        ("max_leases", "1000001"),
        ("max_leases", "99999999999999999999999"),
        ("idle_timeout_secs", "0"),
        ("max_http_head_bytes", "0x10"),
    ] {
        let e = Limits::from_pairs(&pairs(&[(key, bad)])).unwrap_err();
        assert!(
            matches!(&e, LimitsError::BadValue { key: k, .. } if k == key),
            "{key}={bad}: {e:?}"
        );
        assert!(e.to_string().contains(key), "{e}");
    }
    // An unknown key with a bad value is still reported as unknown.
    assert!(matches!(
        Limits::from_pairs(&pairs(&[("bogus", "x")])),
        Err(LimitsError::UnknownKey(_))
    ));
    let dup = Limits::from_pairs(&pairs(&[("max_leases", "1"), ("max_leases", "2")])).unwrap_err();
    assert_eq!(dup, LimitsError::Duplicate("max_leases".into()));
    // The boundary itself is accepted.
    assert_eq!(
        Limits::from_pairs(&pairs(&[("max_leases", "1000000")]))
            .unwrap()
            .max_leases,
        1_000_000
    );
    assert_eq!(
        Limits::from_pairs(&pairs(&[("max_leases", "1")]))
            .unwrap()
            .max_leases,
        1
    );
}

#[test]
fn gate_refuses_past_cap_and_releases_on_drop() {
    let gate = Gate::new(2);
    let a = gate.acquire().unwrap();
    let b = gate.acquire().unwrap();
    assert_eq!(gate.in_use(), 2);
    assert!(gate.acquire().is_none());
    drop(a);
    assert_eq!(gate.in_use(), 1);
    let c = gate.acquire().unwrap();
    assert!(gate.acquire().is_none());
    drop((b, c));
    assert_eq!(gate.in_use(), 0);
    assert_eq!(gate.cap(), 2);
}

#[test]
fn gate_of_zero_admits_nobody() {
    assert!(Gate::new(0).acquire().is_none());
}

#[test]
fn gate_clone_shares_the_count() {
    let g = Gate::new(1);
    let g2 = g.clone();
    let _p = g.acquire().unwrap();
    assert!(g2.acquire().is_none());
}

#[test]
fn gate_never_exceeds_cap_under_contention() {
    const CAP: usize = 5;
    let gate = Gate::new(CAP);
    let live = Arc::new(AtomicUsize::new(0));
    let peak = Arc::new(AtomicUsize::new(0));
    let granted = Arc::new(AtomicUsize::new(0));
    let handles: Vec<_> = (0..16)
        .map(|_| {
            let (gate, live, peak, granted) =
                (gate.clone(), live.clone(), peak.clone(), granted.clone());
            std::thread::spawn(move || {
                for _ in 0..2000 {
                    if let Some(p) = gate.acquire() {
                        let now = live.fetch_add(1, Ordering::SeqCst) + 1;
                        peak.fetch_max(now, Ordering::SeqCst);
                        granted.fetch_add(1, Ordering::SeqCst);
                        std::thread::yield_now();
                        live.fetch_sub(1, Ordering::SeqCst);
                        drop(p);
                    }
                }
            })
        })
        .collect();
    for h in handles {
        h.join().unwrap();
    }
    assert!(
        peak.load(Ordering::SeqCst) <= CAP,
        "peak {}",
        peak.load(Ordering::SeqCst)
    );
    assert!(granted.load(Ordering::SeqCst) > 0);
    assert_eq!(gate.in_use(), 0, "every permit was released");
}

#[test]
fn rate_limiter_burst_then_refill() {
    let clock = Arc::new(ManualClock::new(1_000_000));
    let rl = RateLimiter::new(clock.clone(), 3, 2, 16);
    let p = ip(1);
    assert!(rl.allow(p) && rl.allow(p) && rl.allow(p));
    assert!(!rl.allow(p), "burst exhausted");
    clock.advance(499);
    assert!(!rl.allow(p), "half a second at 2/s is under one token");
    clock.advance(1);
    assert!(rl.allow(p), "one token after 500 ms");
    assert!(!rl.allow(p));
    // Idle time never banks more than the burst.
    clock.advance(3_600_000);
    assert!(rl.allow(p) && rl.allow(p) && rl.allow(p));
    assert!(!rl.allow(p));
}

#[test]
fn rate_limiter_is_per_peer() {
    let clock = Arc::new(ManualClock::new(0));
    let rl = RateLimiter::new(clock, 1, 0, 16);
    assert!(rl.allow(ip(1)));
    assert!(!rl.allow(ip(1)));
    assert!(rl.allow(ip(2)), "another peer has its own bucket");
    assert!(!rl.allow(ip(1)), "zero refill never refills");
}

#[test]
fn rate_limiter_survives_clock_going_backwards() {
    let clock = Arc::new(ManualClock::new(10_000));
    let rl = RateLimiter::new(clock.clone(), 1, 1000, 4);
    assert!(rl.allow(ip(1)));
    clock.set(0);
    assert!(!rl.allow(ip(1)), "a backwards step must not mint tokens");
    clock.set(10_000);
    assert!(
        !rl.allow(ip(1)),
        "returning to the old time must not mint tokens either"
    );
}

/// A correction of the wall clock (NTP, a host resuming) does not stop the refill.
#[test]
fn rate_limiter_refills_after_the_wall_clock_steps_back() {
    let clock = Arc::new(ManualClock::new(10_000_000));
    let rl = RateLimiter::new(clock.clone(), 2, 10, 4);
    assert!(rl.allow(ip(1)));
    assert!(rl.allow(ip(1)));
    clock.set(10_000_000 - 3_600_000);
    clock.advance(600_000);
    assert!(rl.allow(ip(1)));
}

/// A clock with only the wall reading (any closure) recovers from a step back too: the first
/// look after it mints nothing, and refill goes on from there.
#[test]
fn rate_limiter_with_a_wall_clock_only_recovers_from_a_step_back() {
    let now = Arc::new(AtomicU64::new(10_000_000));
    let reading = Arc::clone(&now);
    let clock = Arc::new(move || reading.load(Ordering::SeqCst));
    let rl = RateLimiter::new(clock, 1, 10, 4);
    assert!(rl.allow(ip(1)));
    now.store(1_000, Ordering::SeqCst);
    assert!(!rl.allow(ip(1)), "a backwards step must not mint tokens");
    now.store(1_100, Ordering::SeqCst);
    assert!(rl.allow(ip(1)));
}

#[test]
fn rate_limiter_table_is_bounded_and_evicts_oldest() {
    let clock = Arc::new(ManualClock::new(0));
    let rl = RateLimiter::new(clock, 1, 0, 3);
    for n in 0..1000 {
        rl.allow(ip(n));
        assert!(rl.tracked_peers() <= 3);
    }
    assert_eq!(rl.tracked_peers(), 3);

    // Least recently used goes first: touch peer 1, then add a fourth; peer 2 is evicted.
    let clock = Arc::new(ManualClock::new(0));
    let rl = RateLimiter::new(clock, 1, 0, 3);
    for n in 1..=3 {
        assert!(rl.allow(ip(n)));
    }
    assert!(!rl.allow(ip(1)), "touch 1 (denied, but still recent)");
    assert!(rl.allow(ip(4)), "evicts 2");
    assert!(!rl.allow(ip(1)), "1 kept its drained bucket");
    assert!(rl.allow(ip(2)), "2 was evicted and starts fresh");
}

#[test]
fn rate_limiter_from_limits_and_threads() {
    let l = Limits::default()
        .with_rate_burst(50)
        .with_rate_per_sec(0)
        .with_rate_table_entries(8);
    let rl = Arc::new(RateLimiter::from_limits(Arc::new(ManualClock::new(0)), &l));
    let allowed = Arc::new(AtomicUsize::new(0));
    let handles: Vec<_> = (0..8)
        .map(|_| {
            let (rl, allowed) = (rl.clone(), allowed.clone());
            std::thread::spawn(move || {
                for _ in 0..100 {
                    if rl.allow(ip(1)) {
                        allowed.fetch_add(1, Ordering::SeqCst);
                    }
                }
            })
        })
        .collect();
    for h in handles {
        h.join().unwrap();
    }
    assert_eq!(allowed.load(Ordering::SeqCst), 50);
}

#[test]
fn peer_gate_caps_each_address_and_releases_on_drop() {
    let gate = PeerGate::new(2);
    let a = gate.acquire(ip(1)).unwrap();
    let _b = gate.acquire(ip(1)).unwrap();
    assert!(gate.acquire(ip(1)).is_none());
    assert!(gate.acquire(ip(2)).is_some(), "another address has its own");
    // The mapped form of an IPv4 address is the same peer.
    let mapped: IpAddr = "::ffff:10.0.0.1".parse().unwrap();
    assert!(gate.acquire(mapped).is_none());
    drop(a);
    assert!(gate.clone().acquire(ip(1)).is_some());
}

#[test]
fn parse_the_hostile_peer_keys() {
    let d = Limits::default();
    assert_eq!(
        (d.max_tftp_transfers_per_ip, d.max_http_connections_per_ip),
        (4, 4)
    );
    assert_eq!(d.http_connection_time, Duration::from_secs(600));
    assert_eq!(d.tftp_first_ack_time, Duration::from_secs(5));
    assert_eq!(d.max_log_bytes, 32 << 20);
    let l = Limits::from_pairs(&pairs(&[
        ("max_tftp_transfers_per_ip", "2"),
        ("max_http_connections_per_ip", "3"),
        ("http_connection_secs", "7"),
        ("tftp_first_ack_secs", "8"),
        ("max_log_mib", "9"),
    ]))
    .unwrap();
    let want = Limits::default()
        .with_max_tftp_transfers_per_ip(2)
        .with_max_http_connections_per_ip(3)
        .with_http_connection_time(Duration::from_secs(7))
        .with_tftp_first_ack_time(Duration::from_secs(8))
        .with_max_log_bytes(9 << 20);
    assert_eq!(l, want);
}
