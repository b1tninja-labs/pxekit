//! Public-API tests for `pxeserve::config`.

use std::fs;
use std::io;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use pxeserve::config::{
    ConfigError, DHCP_ACK_TEXT, Mode, RawConfig, Transport, bind_failure_message, full_dhcp_warning,
};

static COUNTER: AtomicUsize = AtomicUsize::new(0);

/// A scratch tree under the system temp directory, removed on drop.
struct Tree(PathBuf);

impl Tree {
    fn new() -> Self {
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let base = std::env::temp_dir().join(format!("pxeserve-cfg-{}-{n}", std::process::id()));
        fs::create_dir_all(base.join("root").join("boot")).unwrap();
        fs::create_dir_all(base.join("logs")).unwrap();
        fs::write(base.join("root").join("pxelinux.0"), b"x").unwrap();
        fs::write(base.join("root").join("boot").join("bootx64.efi"), b"y").unwrap();
        Self(base)
    }
    fn root(&self) -> PathBuf {
        self.0.join("root")
    }
    fn logs(&self) -> PathBuf {
        self.0.join("logs")
    }
    /// Config text with a valid root and one bind; `extra` is appended.
    fn text(&self, extra: &str) -> String {
        format!(
            "bind = 192.168.50.1\nroot = {}\n{extra}",
            self.root().display()
        )
    }
    fn raw(&self, extra: &str) -> RawConfig {
        RawConfig::parse(&self.text(extra), "test").unwrap()
    }
}

impl Drop for Tree {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn err_of(raw: &RawConfig) -> ConfigError {
    raw.validate().expect_err("expected a validation error")
}

fn msg(e: &ConfigError) -> String {
    e.to_string()
}

#[test]
fn minimal_config_validates_with_defaults() {
    let t = Tree::new();
    let c = t.raw("").validate().unwrap();
    assert_eq!(c.binds, vec!["192.168.50.1".parse::<IpAddr>().unwrap()]);
    assert_eq!(c.mode, Mode::ProxyDhcp);
    assert_eq!(
        (
            c.ports.dhcp,
            c.ports.dhcp_client,
            c.ports.tftp,
            c.ports.proxy,
            c.ports.http
        ),
        (67, 68, 69, 4011, 80)
    );
    assert!(c.log_file.is_none());
    assert!(c.dhcp_warning().is_none());
}

#[test]
fn no_bind_refuses_to_start() {
    let t = Tree::new();
    let raw = RawConfig::parse(&format!("root = {}\n", t.root().display()), "t").unwrap();
    assert_eq!(err_of(&raw), ConfigError::NoBind);
    assert!(msg(&ConfigError::NoBind).contains("bind"));
}

#[test]
fn wildcard_needs_explicit_flag() {
    let t = Tree::new();
    for w in ["0.0.0.0", "::"] {
        let text = format!("bind = {w}\nroot = {}\n", t.root().display());
        let raw = RawConfig::parse(&text, "t").unwrap();
        let e = err_of(&raw);
        assert!(matches!(e, ConfigError::WildcardNotAllowed { .. }), "{e}");
        assert!(msg(&e).contains("--allow-wildcard"));
        let allowed = RawConfig::parse(&format!("allow_wildcard = true\n{text}"), "t").unwrap();
        assert!(allowed.validate().unwrap().allow_wildcard);
    }
}

#[test]
fn bind_must_be_an_ip_not_a_name_or_duplicate() {
    let t = Tree::new();
    let mut raw = t.raw("");
    raw.bind = vec!["eth0".to_owned()];
    assert!(msg(&err_of(&raw)).contains("`bind`"));
    raw.bind = vec!["10.0.0.1".to_owned(), "10.0.0.1".to_owned()];
    assert!(matches!(err_of(&raw), ConfigError::DuplicateKey { .. }));
    raw.bind = vec!["224.0.0.1".to_owned()];
    assert!(msg(&err_of(&raw)).contains("multicast"));
}

#[test]
fn relays_are_unicast_ip_source_addresses_and_none_by_default() {
    let t = Tree::new();
    assert_eq!(t.raw("").validate().unwrap().relays, [] as [IpAddr; 0]);
    let c = t
        .raw("relay = 10.0.0.1\nrelay = 10.0.1.1\n")
        .validate()
        .unwrap();
    assert_eq!(
        c.relays,
        ["10.0.0.1", "10.0.1.1"].map(|a| a.parse::<IpAddr>().unwrap())
    );
    assert!(c.startup_message().contains("relayed by 10.0.1.1"));
    for bad in [
        "router",
        "0.0.0.0",
        "255.255.255.255",
        "224.0.0.1",
        "::",
        "ff02::1:2",
        "10.0.0.0/24",
    ] {
        let e = err_of(&t.raw(&format!("relay = {bad}\n")));
        assert!(msg(&e).contains("`relay`"), "{bad}: {e}");
    }
    let twice = t.raw("relay = 10.0.0.1\nrelay = 10.0.0.1\n");
    assert!(matches!(err_of(&twice), ConfigError::DuplicateKey { .. }));
    let v6 = t.raw("relay = fd00::1\n").validate().unwrap();
    assert_eq!(v6.relays, ["fd00::1".parse::<IpAddr>().unwrap()]);
    // The command line replaces the file's list.
    let mut file = t.raw("relay = 10.0.0.1\n");
    file.merge(RawConfig {
        relay: vec!["10.0.0.2".to_owned()],
        ..RawConfig::default()
    });
    assert_eq!(
        file.validate().unwrap().relays,
        ["10.0.0.2".parse::<IpAddr>().unwrap()]
    );
}

#[test]
fn full_dhcp_needs_mode_ack_and_switch() {
    let t = Tree::new();
    // mode alone
    let mut raw = t.raw("mode = dhcp\nswitch = LabSwitch\n");
    let e = err_of(&raw);
    assert!(msg(&e).contains("i-am-the-only-dhcp-server"), "{e}");
    // wrong ack
    raw.dhcp_ack = Some("yes".to_owned());
    assert!(matches!(err_of(&raw), ConfigError::DhcpGuard { .. }));
    // right ack, no switch
    let mut no_switch = t.raw("mode = dhcp\n");
    no_switch.dhcp_ack = Some(DHCP_ACK_TEXT.to_owned());
    assert!(msg(&err_of(&no_switch)).contains("`switch`"));
    // all present
    raw.dhcp_ack = Some(DHCP_ACK_TEXT.to_owned());
    let c = raw.validate().unwrap();
    assert_eq!(
        c.mode,
        Mode::Dhcp {
            switch: "LabSwitch".to_owned()
        }
    );
    let warning = c.dhcp_warning().unwrap();
    assert!(warning.contains("WARNING") && warning.contains("LabSwitch"));
    assert_eq!(warning, full_dhcp_warning("LabSwitch"));
    let start = c.startup_message();
    assert!(start.contains("FULL DHCP") && start.contains("192.168.50.1"));
}

#[test]
fn ack_without_dhcp_mode_is_refused_and_wildcard_dhcp_too() {
    let t = Tree::new();
    let mut raw = t.raw("");
    raw.dhcp_ack = Some(DHCP_ACK_TEXT.to_owned());
    assert!(matches!(err_of(&raw), ConfigError::DhcpGuard { .. }));
    let mut w = t.raw("mode = dhcp\nswitch = S\nallow_wildcard = true\n");
    w.bind = vec!["0.0.0.0".to_owned()];
    w.dhcp_ack = Some(DHCP_ACK_TEXT.to_owned());
    assert!(msg(&err_of(&w)).contains("wildcard"));
}

#[test]
fn ack_text_cannot_come_from_a_file() {
    let e = RawConfig::parse("i_am_the_only_dhcp_server = x\n", "t").unwrap_err();
    assert!(matches!(e, ConfigError::UnknownKey { .. }));
}

#[test]
fn unknown_mode_is_named() {
    let t = Tree::new();
    let e = err_of(&t.raw("mode = turbo\n"));
    assert!(msg(&e).contains("`mode`"));
}

#[test]
fn proxy_startup_message_states_mode_and_interface() {
    let t = Tree::new();
    let c = t.raw("switch = LabSwitch\n").validate().unwrap();
    let s = c.startup_message();
    assert!(s.contains("ProxyDHCP"), "{s}");
    assert!(s.contains("192.168.50.1") && s.contains("LabSwitch"), "{s}");
}

#[test]
fn ports_are_configurable_and_checked() {
    let t = Tree::new();
    let c = t
        .raw("[ports]\ndhcp = 6767\ndhcp_client = 6868\ntftp = 6969\nproxy = 4012\nhttp = 8080\n")
        .validate()
        .unwrap();
    assert_eq!(
        (
            c.ports.dhcp,
            c.ports.dhcp_client,
            c.ports.tftp,
            c.ports.proxy,
            c.ports.http
        ),
        (6767, 6868, 6969, 4012, 8080)
    );
    for bad in ["0", "65536", "-1", "abc"] {
        let e = err_of(&t.raw(&format!("[ports]\ntftp = {bad}\n")));
        assert!(msg(&e).contains("ports.tftp"), "{bad}: {e}");
    }
    // UDP collision names the second key; TCP may equal a UDP number.
    let e = err_of(&t.raw("[ports]\ntftp = 67\n"));
    assert!(
        msg(&e).contains("ports.tftp") && msg(&e).contains("ports.dhcp"),
        "{e}"
    );
    assert!(t.raw("[ports]\nhttp = 69\n").validate().is_ok());
}

#[test]
fn unknown_keys_sections_and_duplicates_are_errors_naming_the_key() {
    let e = RawConfig::parse("rooot = x\n", "t").unwrap_err();
    assert_eq!(
        e,
        ConfigError::UnknownKey {
            key: "rooot".into()
        }
    );
    assert!(msg(&e).contains("rooot"));
    let e = RawConfig::parse("[ports]\nftp = 21\n", "t").unwrap_err();
    assert!(msg(&e).contains("ports.ftp"));
    let e = RawConfig::parse("[nope]\n", "t").unwrap_err();
    assert!(matches!(e, ConfigError::UnknownSection { .. }));
    let e = RawConfig::parse("root = a\nroot = b\n", "t").unwrap_err();
    assert!(msg(&e).contains("`root`"));
    let e = RawConfig::parse("[arch]\n7 = a\n7 = b\n", "t").unwrap_err();
    assert!(msg(&e).contains("arch.7"));
    let e = RawConfig::parse("[ports]\ntftp = 1\ntftp = 2\n", "t").unwrap_err();
    assert!(msg(&e).contains("ports.tftp"));
}

#[test]
fn syntax_errors_carry_line_numbers() {
    for (text, line) in [
        ("root = a\njunk\n", 2),
        ("[ports\n", 1),
        ("\n\n= v\n", 3),
        ("root =\n", 1),
    ] {
        let e = RawConfig::parse(text, "f.conf").unwrap_err();
        assert!(
            matches!(&e, ConfigError::Syntax { line: l, .. } if *l == line),
            "{text}: {e}"
        );
        assert!(msg(&e).starts_with(&format!("f.conf:{line}:")));
    }
}

#[test]
fn comments_blank_lines_and_hash_in_values() {
    let raw = RawConfig::parse("# c\n; c\n\n root = D:\\a#b \n", "t").unwrap();
    assert_eq!(raw.root.as_deref(), Some("D:\\a#b"));
}

#[test]
fn root_is_required_and_must_be_a_directory() {
    let t = Tree::new();
    let raw = RawConfig::parse("bind = 10.0.0.1\n", "t").unwrap();
    assert!(matches!(err_of(&raw), ConfigError::Missing { .. }));
    let missing = t.0.join("nope");
    let raw = RawConfig::parse(
        &format!("bind = 10.0.0.1\nroot = {}\n", missing.display()),
        "t",
    )
    .unwrap();
    let e = err_of(&raw);
    assert!(matches!(e, ConfigError::PathMissing { .. }));
    assert!(msg(&e).contains("`root`"));
    let file = t.root().join("pxelinux.0");
    let raw = RawConfig::parse(
        &format!("bind = 10.0.0.1\nroot = {}\n", file.display()),
        "t",
    )
    .unwrap();
    assert!(matches!(err_of(&raw), ConfigError::PathMissing { .. }));
}

#[test]
fn log_file_must_be_outside_root() {
    let t = Tree::new();
    let ok = t.logs().join("a.log");
    let c = t
        .raw(&format!("log_file = {}\n", ok.display()))
        .validate()
        .unwrap();
    assert!(c.log_file.unwrap().ends_with("a.log"));
    for inside in [
        t.root().join("a.log"),
        t.root().join("boot").join("a.log"),
        t.root().join("boot").join("..").join("a.log"),
    ] {
        let e = err_of(&t.raw(&format!("log_file = {}\n", inside.display())));
        assert!(matches!(e, ConfigError::LogInsideRoot { .. }), "{e}");
        assert!(msg(&e).contains("log_file"));
    }
    // A missing directory is an error too.
    let e = err_of(&t.raw(&format!(
        "log_file = {}\n",
        t.0.join("gone").join("a.log").display()
    )));
    assert!(matches!(e, ConfigError::PathMissing { .. }));
}

#[test]
fn arch_entries_must_name_existing_files_inside_the_root() {
    let t = Tree::new();
    let c = t
        .raw("[arch]\n0 = pxelinux.0\n7 = boot/bootx64.efi\n")
        .validate()
        .unwrap();
    assert_eq!(c.boot_files[&0].name, "pxelinux.0");
    assert!(c.boot_files[&7].path.is_file());

    let e = err_of(&t.raw("[arch]\n7 = missing.efi\n"));
    assert!(matches!(e, ConfigError::PathMissing { .. }));
    assert!(msg(&e).contains("arch.7"));

    // A directory is not a boot file.
    assert!(msg(&err_of(&t.raw("[arch]\n7 = boot\n"))).contains("arch.7"));
    for escape in ["../logs/x", "/etc/passwd", "boot/../pxelinux.0", "C:/x"] {
        let e = err_of(&t.raw(&format!("[arch]\n7 = {escape}\n")));
        assert!(msg(&e).contains("arch.7"), "{escape}: {e}");
    }
    for bad in ["x", "-1", "65536", ""] {
        let mut raw = t.raw("");
        raw.arch = vec![(bad.to_owned(), "pxelinux.0".to_owned())];
        assert!(msg(&err_of(&raw)).contains(&format!("arch.{bad}")), "{bad}");
    }
}

#[test]
fn arch_numbers_equal_after_parsing_are_duplicates() {
    let t = Tree::new();
    let mut raw = t.raw("");
    raw.arch = vec![
        ("7".to_owned(), "pxelinux.0".to_owned()),
        ("07".to_owned(), "pxelinux.0".to_owned()),
    ];
    assert!(matches!(err_of(&raw), ConfigError::DuplicateKey { .. }));
}

#[test]
fn http_boot_urls_are_separate_and_checked() {
    let t = Tree::new();
    let c = t
        .raw("[http_boot]\n7 = http://192.168.50.1/boot/bootx64.efi\n")
        .validate()
        .unwrap();
    assert_eq!(c.http_boot_urls[&7], "http://192.168.50.1/boot/bootx64.efi");
    assert!(c.boot_files.is_empty());
    for bad in [
        "https://h/x",
        "ftp://h/x",
        "h/x",
        "http:///x",
        "http://h/a b",
    ] {
        let e = err_of(&t.raw(&format!("[http_boot]\n7 = {bad}\n")));
        assert!(msg(&e).contains("http_boot.7"), "{bad}: {e}");
        if bad.starts_with("https") {
            assert!(msg(&e).contains("HTTPS"), "{e}");
        }
    }
}

#[test]
fn limits_pass_through_raw_and_in_order() {
    let t = Tree::new();
    let c = t
        .raw("[limits]\nb = 2\na = hello world\n")
        .validate()
        .unwrap();
    assert_eq!(
        c.limits,
        vec![("b".into(), "2".into()), ("a".into(), "hello world".into())]
    );
}

#[test]
fn bad_bool_is_named() {
    let t = Tree::new();
    assert!(msg(&err_of(&t.raw("allow_wildcard = maybe\n"))).contains("allow_wildcard"));
}

#[test]
fn merge_lets_the_command_line_win() {
    let t = Tree::new();
    let mut file = t.raw("[ports]\ntftp = 6969\n[arch]\n0 = pxelinux.0\n");
    let mut cli = RawConfig {
        bind: vec!["10.9.9.9".to_owned()],
        ..RawConfig::default()
    };
    cli.ports.insert("tftp".to_owned(), "7070".to_owned());
    cli.arch
        .push(("0".to_owned(), "boot/bootx64.efi".to_owned()));
    file.merge(cli);
    let c = file.validate().unwrap();
    assert_eq!(c.binds, vec!["10.9.9.9".parse::<IpAddr>().unwrap()]);
    assert_eq!(c.ports.tftp, 7070);
    assert_eq!(c.boot_files[&0].name, "boot/bootx64.efi");
}

#[test]
fn from_file_reports_io_and_reads_text() {
    let t = Tree::new();
    let e = RawConfig::from_file(&t.0.join("absent.conf")).unwrap_err();
    assert!(matches!(e, ConfigError::Io { .. }));
    let p = t.0.join("ok.conf");
    fs::write(&p, t.text("")).unwrap();
    assert!(RawConfig::from_file(&p).unwrap().validate().is_ok());
}

#[test]
fn bind_failure_message_names_port_and_causes() {
    let addr: IpAddr = "192.168.50.1".parse().unwrap();
    let in_use = io::Error::from(io::ErrorKind::AddrInUse);
    let m = bind_failure_message("TFTP", Transport::Udp, addr, 69, &in_use);
    assert!(
        m.contains("UDP 192.168.50.1:69") && m.contains("TFTP"),
        "{m}"
    );
    assert!(m.contains("another") && m.contains("service"), "{m}");
    let denied = io::Error::from(io::ErrorKind::PermissionDenied);
    let m = bind_failure_message("HTTP", Transport::Tcp, addr, 80, &denied);
    assert!(m.contains("TCP") && m.contains("Windows firewall"), "{m}");
    let other = io::Error::other("x");
    assert!(bind_failure_message("DHCP", Transport::Udp, addr, 67, &other).contains("67"));
}

#[test]
fn garbage_never_panics() {
    let samples = [
        "",
        "=",
        "[",
        "[]",
        "]=[",
        "\0\0\0",
        "a=b=c",
        "[ports]\n[ports]\n",
        "bind = \u{feff}",
        "root = é\n[arch]\n999999999999999999999 = x\n",
        "\r\n\r\n",
    ];
    for s in samples {
        if let Ok(raw) = RawConfig::parse(s, "g") {
            let _ = raw.validate();
        }
    }
    let _ = Path::new("");
}

#[test]
fn ipxe_script_is_a_checked_file_under_the_root() {
    let t = Tree::new();
    fs::write(t.root().join("chain.ipxe"), b"#!ipxe\n").unwrap();
    let c = t.raw("ipxe_script = chain.ipxe\n").validate().unwrap();
    assert_eq!(c.ipxe_script.as_ref().unwrap().name, "chain.ipxe");
    assert!(c.ipxe_script.as_ref().unwrap().path.is_file());
    assert!(c.startup_message().contains("chain.ipxe"));
    // Absent by default.
    assert!(t.raw("").validate().unwrap().ipxe_script.is_none());
    for bad in ["missing.ipxe", "../secret.txt", "boot"] {
        let e = err_of(&t.raw(&format!("ipxe_script = {bad}\n")));
        assert!(msg(&e).contains("ipxe_script"), "{bad}: {e}");
    }
    assert!(matches!(
        RawConfig::parse(
            "ipxe_script = a
ipxe_script = b
",
            "test"
        ),
        Err(ConfigError::DuplicateKey { .. })
    ));
}

#[test]
fn ipxe_script_url_must_be_plain_http() {
    let t = Tree::new();
    let c = t
        .raw("ipxe_script_url = http://192.168.50.1/chain.ipxe\n")
        .validate()
        .unwrap();
    assert_eq!(
        c.ipxe_script_url.as_deref(),
        Some("http://192.168.50.1/chain.ipxe")
    );
    for bad in [
        "https://h/x",
        "ftp://h/x",
        "h/x",
        "http:///x",
        "http://h/a b",
    ] {
        let e = err_of(&t.raw(&format!("ipxe_script_url = {bad}\n")));
        assert!(msg(&e).contains("ipxe_script_url"), "{bad}: {e}");
    }
}

/// A config with an IPv4 bind from `Tree::text` plus the extra IPv6 lines.
fn v6(t: &Tree, extra: &str) -> RawConfig {
    t.raw(extra)
}

#[test]
fn interface_is_an_index_beside_a_specific_ipv6_bind() {
    let t = Tree::new();
    assert_eq!(
        v6(&t, "bind = fd00::1\n").validate().unwrap().interface,
        None
    );
    let c = v6(&t, "bind = fd00::1\ninterface = 12\n")
        .validate()
        .unwrap();
    assert_eq!(c.interface, Some(12));
    let c = v6(&t, "bind = fd00::1\ninterface = 4294967295\n")
        .validate()
        .unwrap();
    assert_eq!(c.interface, Some(u32::MAX));
}

#[test]
fn interface_rejects_what_is_not_an_index() {
    let t = Tree::new();
    for bad in ["0", "Ethernet", "-1", "4294967296", "1.5", "0x10"] {
        let m = msg(&err_of(&v6(
            &t,
            &format!("bind = fd00::1\ninterface = {bad}\n"),
        )));
        assert!(m.contains("`interface`") && m.contains(bad), "{bad}: {m}");
    }
    let e = RawConfig::parse("interface = 1\ninterface = 2\n", "t").unwrap_err();
    assert!(msg(&e).contains("interface"));
}

#[test]
fn interface_needs_a_specific_ipv6_bind_address() {
    let t = Tree::new();
    // Only the IPv4 bind from `Tree::text`.
    let m = msg(&err_of(&t.raw("interface = 12\n")));
    assert!(m.contains("`interface`") && m.contains("IPv6"), "{m}");
    // A wildcard IPv6 bind is not specific either.
    let m = msg(&err_of(
        &t.raw("bind = ::\nallow_wildcard = true\ninterface = 12\n"),
    ));
    assert!(m.contains("`interface`") && m.contains("specific"), "{m}");
}

#[test]
fn link_local_bind_needs_the_interface_and_names_the_key() {
    let t = Tree::new();
    let e = err_of(&v6(&t, "bind = fe80::1\n"));
    assert!(
        matches!(&e, ConfigError::Missing { key, .. } if key == "interface"),
        "{e}"
    );
    assert!(msg(&e).contains("`interface`") && msg(&e).contains("fe80::1"));
    // The top of fe80::/10 is still link-local; fec0::/10 (site-local, deprecated) is not.
    assert!(matches!(
        err_of(&v6(&t, "bind = febf::1\n")),
        ConfigError::Missing { .. }
    ));
    assert_eq!(
        v6(&t, "bind = fec0::1\n").validate().unwrap().interface,
        None
    );
    let c = v6(&t, "bind = fe80::1\ninterface = 12\n")
        .validate()
        .unwrap();
    assert_eq!(c.interface, Some(12));
}

#[test]
fn interface_merge_lets_the_command_line_win() {
    let t = Tree::new();
    let mut file = v6(&t, "bind = fd00::1\ninterface = 12\n");
    let cli = RawConfig {
        interface: Some("7".to_owned()),
        ..RawConfig::default()
    };
    file.merge(cli);
    assert_eq!(file.validate().unwrap().interface, Some(7));
    let mut file = v6(&t, "bind = fd00::1\ninterface = 12\n");
    file.merge(RawConfig::default());
    assert_eq!(file.validate().unwrap().interface, Some(12));
}

#[test]
fn boot_server_and_bootp_are_off_by_default() {
    let t = Tree::new();
    let c = t.raw("").validate().unwrap();
    assert!(c.boot_servers.is_empty());
    assert!(c.bootp_file.is_none());
    assert!(!c.bootp_addresses);
}

#[test]
fn a_boot_server_holds_its_own_file() {
    let t = Tree::new();
    let c = t
        .raw("[arch]\n7 = remote/only.efi\n[boot_server]\n7 = 192.168.50.9\n")
        .validate()
        .unwrap();
    assert_eq!(c.boot_servers[&7].to_string(), "192.168.50.9");
    assert_eq!(c.boot_files[&7].name, "remote/only.efi");
    assert!(
        c.startup_message()
            .contains("boot server: arch 7 -> 192.168.50.9")
    );
    // Our own bind address is this server: the file must be here.
    let own = t.raw("[arch]\n7 = remote/only.efi\n[boot_server]\n7 = 192.168.50.1\n");
    assert!(msg(&err_of(&own)).contains("`arch.7`"));
    // The name is still a relative path, and a boot server needs one.
    let escape = t.raw("[arch]\n7 = ../only.efi\n[boot_server]\n7 = 192.168.50.9\n");
    assert!(matches!(
        err_of(&escape),
        ConfigError::PathEscapesRoot { .. }
    ));
    let alone = t.raw("[boot_server]\n7 = 192.168.50.9\n");
    assert!(msg(&err_of(&alone)).contains("`arch.7`"));
    for bad in ["0.0.0.0", "255.255.255.255", "224.0.0.1", "fd00::1", "host"] {
        let e = err_of(&t.raw(&format!(
            "[arch]\n0 = pxelinux.0\n[boot_server]\n0 = {bad}\n"
        )));
        assert!(msg(&e).contains("`boot_server.0`"), "{bad}: {e}");
    }
    let twice = t.raw("[arch]\n0 = pxelinux.0\n[boot_server]\n0 = 10.0.0.1\n00 = 10.0.0.2\n");
    assert!(matches!(err_of(&twice), ConfigError::DuplicateKey { .. }));
}

#[test]
fn bootp_needs_a_file_and_addresses_need_full_dhcp() {
    let t = Tree::new();
    let c = t.raw("bootp_file = pxelinux.0\n").validate().unwrap();
    assert_eq!(c.bootp_file.as_ref().unwrap().name, "pxelinux.0");
    assert!(!c.bootp_addresses);
    assert!(c.startup_message().contains("bootp: file pxelinux.0"));
    for (text, key) in [
        ("bootp_file = missing\n", "`bootp_file`"),
        ("bootp_file = ../pxelinux.0\n", "`bootp_file`"),
        ("bootp_addresses = yes\n", "`bootp_addresses`"),
        (
            "bootp_file = pxelinux.0\nbootp_addresses = true\n",
            "`bootp_addresses`",
        ),
    ] {
        let e = err_of(&t.raw(text));
        assert!(msg(&e).contains(key), "{text}: {e}");
    }
    let long = t.raw(&format!("bootp_file = {}\n", "a".repeat(128)));
    assert!(msg(&err_of(&long)).contains("127 octets"));

    let full = "mode = dhcp\nswitch = s\nbootp_addresses = true\n";
    let mut no_file = t.raw(full);
    no_file.dhcp_ack = Some(DHCP_ACK_TEXT.to_owned());
    assert!(msg(&err_of(&no_file)).contains("`bootp_file`"));
    let mut ok = t.raw(&format!("{full}bootp_file = pxelinux.0\n"));
    ok.dhcp_ack = Some(DHCP_ACK_TEXT.to_owned());
    assert!(ok.validate().unwrap().bootp_addresses);
}

#[test]
fn the_diagnostic_switches_are_off_by_default_and_parse_as_booleans() {
    let t = Tree::new();
    let c = t.raw("").validate().unwrap();
    assert!(!c.log_packets);
    assert!(!c.pxe_vendor_option);
    // `log_packets` works in either mode.
    assert!(
        t.raw("log_packets = true\n")
            .validate()
            .unwrap()
            .log_packets
    );
    assert!(
        !t.raw("log_packets = false\n")
            .validate()
            .unwrap()
            .log_packets
    );
    for text in ["log_packets = yes\n", "pxe_vendor_option = 1\n"] {
        let key = text.split(' ').next().unwrap();
        let e = err_of(&t.raw(text));
        assert!(msg(&e).contains(&format!("`{key}`")), "{text}: {e}");
    }
    // Each key may appear once.
    let twice = RawConfig::parse("log_packets = true\nlog_packets = false\n", "test");
    assert!(matches!(twice, Err(ConfigError::DuplicateKey { .. })));
}

#[test]
fn pxe_vendor_option_is_for_full_dhcp_only() {
    let t = Tree::new();
    let e = err_of(&t.raw("pxe_vendor_option = true\n"));
    assert!(msg(&e).contains("`pxe_vendor_option`"), "{e}");
    let mut full = t.raw("mode = dhcp\nswitch = s\npxe_vendor_option = true\n");
    full.dhcp_ack = Some(DHCP_ACK_TEXT.to_owned());
    assert!(full.validate().unwrap().pxe_vendor_option);
    // Off is fine anywhere.
    assert!(
        !t.raw("pxe_vendor_option = false\n")
            .validate()
            .unwrap()
            .pxe_vendor_option
    );
}

#[test]
fn a_name_with_a_nul_is_not_a_path_inside_the_root() {
    let t = Tree::new();
    // A file held by another boot server is not looked for on disk, so only this check is left.
    let mut raw = t.raw("[arch]\n7 = x\n[boot_server]\n7 = 10.9.9.9\n");
    raw.arch
        .iter_mut()
        .for_each(|(_, name)| *name = "a\0b".to_owned());
    let e = err_of(&raw);
    assert!(matches!(e, ConfigError::PathEscapesRoot { .. }), "{e}");
    let mut raw = t.raw("");
    raw.ipxe_script = Some("a\0b".to_owned());
    let e = err_of(&raw);
    assert!(matches!(e, ConfigError::PathEscapesRoot { .. }), "{e}");
}

#[test]
fn a_log_file_that_links_into_the_root_is_refused() {
    let t = Tree::new();
    let link = t.logs().join("link.log");
    // A junction needs no privilege on Windows, where a symbolic link to a file does.
    #[cfg(windows)]
    {
        let made = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .args([&link, &t.root().join("boot")])
            .output()
            .unwrap();
        assert!(made.status.success(), "{made:?}");
    }
    #[cfg(unix)]
    std::os::unix::fs::symlink(t.root().join("boot"), &link).unwrap();
    let e = err_of(&t.raw(&format!("log_file = {}\n", link.display())));
    // The tree is removed by walking it: take the link out first.
    let _ = fs::remove_dir(&link).or_else(|_| fs::remove_file(&link));
    assert!(matches!(e, ConfigError::LogInsideRoot { .. }), "{e}");
}

#[test]
fn boot_urls_are_held_to_the_check_the_server_makes_at_start() {
    let t = Tree::new();
    for bad in [
        "http://10.0.0.1/a[1].efi",
        "http://10.0.0.1/a#f",
        "http://u@10.0.0.1/x",
        "http://10.0.0.1:99999/x",
        "http://10.0.0.1/bo\u{f6}t.efi",
        "http://@",
        "http://#",
        "http://?",
        "http://]",
        "http://\u{e9}",
    ] {
        let e = err_of(&t.raw(&format!("[http_boot]\n16 = {bad}\n")));
        assert!(msg(&e).contains("http_boot.16"), "{bad}: {e}");
        let e = err_of(&t.raw(&format!("ipxe_script_url = {bad}\n")));
        assert!(msg(&e).contains("ipxe_script_url"), "{bad}: {e}");
    }
}

#[test]
fn boot_urls_with_a_host_name_are_rejected() {
    let t = Tree::new();
    for bad in ["http://boot.lab/x.efi", "http://01.2.3.4/x.efi"] {
        for extra in [
            format!("[http_boot]\n16 = {bad}\n"),
            format!("ipxe_script_url = {bad}\n"),
        ] {
            let e = err_of(&t.raw(&extra));
            assert!(msg(&e).contains("IP address"), "{extra}: {e}");
        }
    }
    let ok = t.raw("[http_boot]\n16 = http://[fd00::1]:8080/x.efi\n");
    assert!(ok.validate().is_ok());
}

#[test]
fn a_utf8_byte_order_mark_is_ignored() {
    for text in ["\u{feff}root = x\n", "\u{feff}# comment\nroot = x\n"] {
        let raw = RawConfig::parse(text, "test").unwrap();
        assert_eq!(raw.root.as_deref(), Some("x"), "{text:?}");
    }
}

#[test]
fn the_v4_mapped_wildcard_needs_allow_wildcard() {
    let t = Tree::new();
    let e = err_of(&t.raw("bind = ::ffff:0.0.0.0\n"));
    assert!(matches!(e, ConfigError::WildcardNotAllowed { .. }), "{e}");
}

#[test]
fn an_override_replaces_the_same_number_however_it_is_spelled() {
    let t = Tree::new();
    let mut file = t.raw("[arch]\n7 = pxelinux.0\n[http_boot]\n16 = http://10.0.0.1/a\n");
    file.merge(RawConfig {
        arch: vec![("07".to_owned(), "boot/bootx64.efi".to_owned())],
        http_boot: vec![("016".to_owned(), "http://10.0.0.1/b".to_owned())],
        ..RawConfig::default()
    });
    let c = file.validate().unwrap();
    assert_eq!(c.boot_files[&7].name, "boot/bootx64.efi");
    assert_eq!(c.http_boot_urls[&16], "http://10.0.0.1/b");

    // One source naming a number twice is still a duplicate.
    let mut file = t.raw("[arch]\n7 = pxelinux.0\n");
    file.merge(RawConfig {
        arch: vec![
            ("7".to_owned(), "pxelinux.0".to_owned()),
            ("07".to_owned(), "pxelinux.0".to_owned()),
        ],
        ..RawConfig::default()
    });
    assert!(matches!(err_of(&file), ConfigError::DuplicateKey { .. }));
}

#[test]
fn file_names_the_tftp_server_refuses_are_rejected() {
    let t = Tree::new();
    for (extra, key) in [
        ("[arch]\n7 = boot/./bootx64.efi\n", "arch.7"),
        ("[arch]\n7 = boot//bootx64.efi\n", "arch.7"),
        ("ipxe_script = pxelinux.0/\n", "ipxe_script"),
        ("bootp_file = boot//bootx64.efi\n", "bootp_file"),
    ] {
        let e = err_of(&t.raw(extra));
        assert!(
            matches!(&e, ConfigError::InvalidValue { key: k, .. } if k == key),
            "{extra}: {e}"
        );
    }
}

/// The server puts `/` on the wire for a `\`, so a Windows spelling stays valid.
#[cfg(windows)]
#[test]
fn a_backslash_separator_is_still_accepted() {
    let t = Tree::new();
    let extra = "ipxe_script = boot\\bootx64.efi\n[arch]\n7 = boot\\bootx64.efi\n";
    assert!(t.raw(extra).validate().is_ok());
}
