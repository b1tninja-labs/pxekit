//! Public-API tests for `pxeserve::cli`.

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

use pxeserve::cli::{CliError, Command, Invocation, parse, usage};
use pxeserve::config::{
    RawConfig, {ConfigError, DHCP_ACK_TEXT, Mode},
};

static COUNTER: AtomicUsize = AtomicUsize::new(0);

struct Dir(PathBuf);

impl Dir {
    fn new() -> Self {
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let d = std::env::temp_dir().join(format!("pxeserve-cli-{}-{n}", std::process::id()));
        fs::create_dir_all(d.join("root")).unwrap();
        fs::write(d.join("root").join("boot.bin"), b"x").unwrap();
        Self(d)
    }
    fn root(&self) -> String {
        self.0.join("root").display().to_string()
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn args(list: &[&str]) -> Vec<String> {
    list.iter().map(|s| (*s).to_owned()).collect()
}

fn run(list: &[&str]) -> Invocation {
    match parse(args(list)).unwrap() {
        Command::Run(i) => *i,
        Command::Help => panic!("unexpected help"),
    }
}

#[test]
fn help_flags() {
    assert_eq!(parse(args(&["--help"])).unwrap(), Command::Help);
    assert_eq!(
        parse(args(&["--bind", "1.2.3.4", "-h"])).unwrap(),
        Command::Help
    );
    assert!(usage().contains("--allow-wildcard") && usage().contains(DHCP_ACK_TEXT));
}

#[test]
fn both_value_syntaxes_work() {
    let a = run(&["--bind", "10.0.0.1", "--root=/x", "--tftp-port", "6969"]);
    assert_eq!(a.overrides.bind, vec!["10.0.0.1"]);
    assert_eq!(a.overrides.root.as_deref(), Some("/x"));
    assert_eq!(a.overrides.ports["tftp"], "6969");
}

#[test]
fn parse_errors() {
    let e = |list: &[&str]| parse(args(list)).unwrap_err();
    assert_eq!(e(&["--nope"]), CliError::UnknownOption("--nope".into()));
    assert_eq!(e(&["-x"]), CliError::UnknownOption("-x".into()));
    assert_eq!(e(&["file"]), CliError::UnexpectedArgument("file".into()));
    assert_eq!(e(&["--bind"]), CliError::MissingValue("--bind".into()));
    assert_eq!(e(&["--bind="]), CliError::MissingValue("--bind".into()));
    assert_eq!(
        e(&["--allow-wildcard=yes"]),
        CliError::UnexpectedValue("--allow-wildcard".into())
    );
    assert_eq!(
        e(&["--root", "a", "--root", "b"]),
        CliError::Repeated("--root".into())
    );
    assert_eq!(
        e(&["--allow-wildcard", "--allow-wildcard"]),
        CliError::Repeated("--allow-wildcard".into())
    );
    assert!(matches!(e(&["--arch", "7"]), CliError::BadPair { .. }));
    assert!(matches!(e(&["--arch", "=x"]), CliError::BadPair { .. }));
    assert!(
        e(&["--arch", "7=a", "--arch", "7=b"])
            .to_string()
            .contains("--arch 7")
    );
    assert!(
        e(&["--tftp-port", "1", "--tftp-port", "2"])
            .to_string()
            .contains("--tftp-port")
    );
}

#[test]
fn pairs_and_wildcard_collect() {
    let a = run(&[
        "--arch",
        "7=boot.bin",
        "--http-boot-url",
        "7=http://h/boot.bin",
        "--limit",
        "max=3",
        "--allow-wildcard",
    ]);
    assert_eq!(
        a.overrides.arch,
        vec![("7".to_owned(), "boot.bin".to_owned())]
    );
    assert_eq!(a.overrides.http_boot.len(), 1);
    assert_eq!(a.overrides.limits, vec![("max".to_owned(), "3".to_owned())]);
    assert_eq!(a.overrides.allow_wildcard.as_deref(), Some("true"));
}

#[test]
fn no_arguments_refuses_to_start_naming_bind() {
    let e = run(&[]).into_config().unwrap_err();
    assert_eq!(e, ConfigError::NoBind);
}

#[test]
fn end_to_end_valid_and_default_proxy() {
    let d = Dir::new();
    let c = run(&[
        "--bind",
        "10.1.1.1",
        "--root",
        &d.root(),
        "--arch",
        "7=boot.bin",
    ])
    .into_config()
    .unwrap();
    assert_eq!(c.mode, Mode::ProxyDhcp);
    assert_eq!(c.boot_files[&7].name, "boot.bin");
}

#[test]
fn wildcard_flag_gates_wildcard() {
    let d = Dir::new();
    let without = run(&["--bind", "0.0.0.0", "--root", &d.root()]).into_config();
    assert!(matches!(
        without,
        Err(ConfigError::WildcardNotAllowed { .. })
    ));
    let with = run(&["--bind", "0.0.0.0", "--allow-wildcard", "--root", &d.root()]).into_config();
    assert!(with.is_ok());
}

#[test]
fn full_dhcp_needs_every_guard_on_the_command_line() {
    let d = Dir::new();
    let base = ["--bind", "10.1.1.1", "--root"];
    let root = d.root();
    let mut ok = base.to_vec();
    ok.extend([root.as_str(), "--mode", "dhcp", "--switch", "Lab"]);
    assert!(run(&ok).into_config().is_err());
    ok.extend(["--i-am-the-only-dhcp-server", DHCP_ACK_TEXT]);
    let c = run(&ok).into_config().unwrap();
    assert_eq!(
        c.mode,
        Mode::Dhcp {
            switch: "Lab".into()
        }
    );
}

#[test]
fn config_file_is_read_and_flags_override() {
    let d = Dir::new();
    let file = d.0.join("p.conf");
    fs::write(
        &file,
        format!(
            "bind = 10.2.2.2\nroot = {}\n[ports]\ntftp = 6969\n",
            d.root()
        ),
    )
    .unwrap();
    let f = file.display().to_string();
    let c = run(&["--config", &f]).into_config().unwrap();
    assert_eq!(
        (c.ports.tftp, c.binds[0].to_string()),
        (6969, "10.2.2.2".into())
    );
    let c = run(&["--config", &f, "--tftp-port", "7070", "--bind", "10.3.3.3"])
        .into_config()
        .unwrap();
    assert_eq!(
        (c.ports.tftp, c.binds[0].to_string()),
        (7070, "10.3.3.3".into())
    );
    let e = run(&["--config", &d.0.join("none.conf").display().to_string()])
        .into_config()
        .unwrap_err();
    assert!(matches!(e, ConfigError::Io { .. }));
}

#[test]
fn unknown_key_in_file_is_reported_through_the_cli() {
    let d = Dir::new();
    let file = d.0.join("bad.conf");
    fs::write(&file, "bogus = 1\n").unwrap();
    let e = run(&["--config", &file.display().to_string()])
        .into_config()
        .unwrap_err();
    assert!(e.to_string().contains("bogus"));
}

#[test]
fn interface_flag_takes_an_index_in_both_syntaxes() {
    assert_eq!(
        run(&["--interface", "12"]).overrides.interface.as_deref(),
        Some("12")
    );
    assert_eq!(
        run(&["--interface=7"]).overrides.interface.as_deref(),
        Some("7")
    );
    let e = |list: &[&str]| parse(args(list)).unwrap_err();
    assert_eq!(
        e(&["--interface"]),
        CliError::MissingValue("--interface".into())
    );
    assert_eq!(
        e(&["--interface", "1", "--interface", "2"]),
        CliError::Repeated("--interface".into())
    );
    assert!(usage().contains("--interface"));
}

#[test]
fn interface_flag_is_validated_with_the_file_and_overrides_it() {
    let d = Dir::new();
    let file = d.0.join("v6.conf");
    fs::write(
        &file,
        format!("bind = fe80::1\ninterface = 12\nroot = {}\n", d.root()),
    )
    .unwrap();
    let f = file.display().to_string();
    assert_eq!(
        run(&["--config", &f]).into_config().unwrap().interface,
        Some(12)
    );
    let c = run(&["--config", &f, "--interface", "9"])
        .into_config()
        .unwrap();
    assert_eq!(c.interface, Some(9));
    // Flags alone: a link-local bind without an interface is an error naming the key.
    let e = run(&["--bind", "fe80::1", "--root", &d.root()])
        .into_config()
        .unwrap_err();
    assert!(e.to_string().contains("`interface`"), "{e}");
    let e = run(&["--bind", "fd00::1", "--root", &d.root(), "--interface", "0"])
        .into_config()
        .unwrap_err();
    assert!(e.to_string().contains("`interface`"), "{e}");
}

#[test]
fn relay_is_a_repeatable_option() {
    let a = run(&["--relay", "10.0.0.1", "--relay=10.0.1.1"]);
    assert_eq!(a.overrides.relay, ["10.0.0.1", "10.0.1.1"]);
    assert!(usage().contains("--relay"));
}

#[test]
fn boot_server_and_bootp_options() {
    let a = run(&[
        "--boot-server",
        "7=10.0.0.9",
        "--boot-server=0=10.0.0.8",
        "--bootp-file",
        "boot.bin",
        "--bootp-addresses",
    ]);
    assert_eq!(
        a.overrides.boot_server,
        [("7", "10.0.0.9"), ("0", "10.0.0.8")].map(|(k, v)| (k.to_owned(), v.to_owned()))
    );
    assert_eq!(a.overrides.bootp_file.as_deref(), Some("boot.bin"));
    assert_eq!(a.overrides.bootp_addresses.as_deref(), Some("true"));
    for flag in ["--boot-server", "--bootp-file", "--bootp-addresses"] {
        assert!(usage().contains(flag), "{flag}");
    }
    for bad in [
        &["--bootp-addresses=true"][..],
        &["--bootp-addresses", "--bootp-addresses"],
        &["--bootp-file", "a", "--bootp-file", "b"],
        &["--boot-server", "7=10.0.0.1", "--boot-server", "7=10.0.0.2"],
        &["--boot-server", "10.0.0.1"],
    ] {
        assert!(parse(args(bad)).is_err(), "{bad:?}");
    }
    // Flags win over the file, entry by entry.
    let mut file = RawConfig::parse(
        "bootp_file = old\nbootp_addresses = false\n[boot_server]\n7 = 10.0.0.1\n9 = 10.0.0.2\n",
        "test",
    )
    .unwrap();
    file.merge(a.overrides);
    assert_eq!(file.bootp_file.as_deref(), Some("boot.bin"));
    assert_eq!(file.bootp_addresses.as_deref(), Some("true"));
    assert_eq!(
        file.boot_server,
        [("7", "10.0.0.9"), ("9", "10.0.0.2"), ("0", "10.0.0.8")]
            .map(|(k, v)| (k.to_owned(), v.to_owned()))
    );
}

#[test]
fn broadcast_listen_is_a_flag_and_a_file_key() {
    let a = run(&["--broadcast-listen"]);
    assert_eq!(a.overrides.broadcast_listen.as_deref(), Some("true"));
    assert!(usage().contains("--broadcast-listen"));
    let mut file = RawConfig::parse("broadcast_listen = false\n", "test").unwrap();
    file.merge(a.overrides);
    assert_eq!(file.broadcast_listen.as_deref(), Some("true"));
}

#[test]
fn diagnostic_flags() {
    let a = run(&["--log-packets", "--pxe-vendor-option"]);
    assert_eq!(a.overrides.log_packets.as_deref(), Some("true"));
    assert_eq!(a.overrides.pxe_vendor_option.as_deref(), Some("true"));
    let none = run(&["--quiet"]);
    assert_eq!(none.overrides.log_packets, None);
    assert_eq!(none.overrides.pxe_vendor_option, None);
    for flag in ["--log-packets", "--pxe-vendor-option"] {
        assert!(usage().contains(flag), "{flag}");
    }
    for bad in [
        &["--log-packets=true"][..],
        &["--log-packets", "--log-packets"],
        &["--pxe-vendor-option=true"],
        &["--pxe-vendor-option", "--pxe-vendor-option"],
    ] {
        assert!(parse(args(bad)).is_err(), "{bad:?}");
    }
    // Flags win over the file.
    let mut file =
        RawConfig::parse("log_packets = false\npxe_vendor_option = false\n", "test").unwrap();
    file.merge(a.overrides);
    assert_eq!(file.log_packets.as_deref(), Some("true"));
    assert_eq!(file.pxe_vendor_option.as_deref(), Some("true"));
}

#[test]
fn the_dhcp6_port_has_a_flag() {
    let a = run(&["--dhcp6-port", "5547"]);
    assert_eq!(
        a.overrides.ports.get("dhcp6").map(String::as_str),
        Some("5547")
    );
}

#[test]
fn spaces_around_a_key_value_pair_are_trimmed() {
    let a = run(&["--arch", " 7 = boot.bin "]);
    assert_eq!(
        a.overrides.arch,
        vec![("7".to_owned(), "boot.bin".to_owned())]
    );
}

#[test]
fn single_use_options_and_flags_cannot_be_repeated() {
    let again = |l: &[&str]| parse(args(l)).unwrap_err();
    assert_eq!(
        again(&["--quiet", "--quiet"]),
        CliError::Repeated("--quiet".into())
    );
    assert_eq!(
        again(&["--switch", "a", "--switch", "b"]),
        CliError::Repeated("--switch".into())
    );
}

#[test]
fn a_lone_dash_is_an_argument_not_an_option() {
    assert_eq!(
        parse(args(&["-"])).unwrap_err(),
        CliError::UnexpectedArgument("-".into())
    );
}
