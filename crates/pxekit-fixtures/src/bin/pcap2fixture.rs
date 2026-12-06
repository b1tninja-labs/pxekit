//! Convert a pcap or pcapng capture into a pxekit fixture.
//!
//! `pcap2fixture --in cap.pcapng --out fx.fixture --client-mac 00-15-5D-AA-00-02 --name gen2-pxe
//!  --provenance real --capture-date 2026-12-05 --host-os-build "..." --guest-generation 2
//!  --guest-firmware "..." --nic-type synthetic --source "..."`
//!
//! Nothing is guessed: every metadata field comes from the command line.

use std::process::ExitCode;

use pxekit_fixtures::capture::{ConvertOptions, from_capture};
use pxekit_fixtures::{Meta, NicType, Provenance, write};

fn parse_mac(s: &str) -> Option<[u8; 6]> {
    let parts: Vec<&str> = s.split(['-', ':']).collect();
    if parts.len() != 6 {
        return None;
    }
    let mut m = [0u8; 6];
    for (i, p) in parts.iter().enumerate() {
        m[i] = u8::from_str_radix(p, 16).ok().filter(|_| p.len() == 2)?;
    }
    Some(m)
}

fn run() -> Result<(), String> {
    let mut args = std::env::args().skip(1);
    let (mut input, mut output, mut mac) = (None, None, None);
    let mut meta = Meta {
        name: String::new(),
        provenance: Provenance::Real,
        capture_date: None,
        host_os_build: None,
        guest_generation: None,
        guest_firmware: None,
        nic_type: None,
        sources: Vec::new(),
    };
    while let Some(flag) = args.next() {
        let mut val = || args.next().ok_or_else(|| format!("{flag} needs a value"));
        match flag.as_str() {
            "--in" => input = Some(val()?),
            "--out" => output = Some(val()?),
            "--client-mac" => mac = Some(parse_mac(&val()?).ok_or("bad --client-mac")?),
            "--name" => meta.name = val()?,
            "--provenance" => {
                meta.provenance = match val()?.as_str() {
                    "real" => Provenance::Real,
                    "synthetic" => Provenance::Synthetic,
                    "emulated" => Provenance::Emulated,
                    _ => return Err("--provenance is real, synthetic or emulated".into()),
                }
            }
            "--capture-date" => meta.capture_date = Some(val()?),
            "--host-os-build" => meta.host_os_build = Some(val()?),
            "--guest-generation" => {
                meta.guest_generation = Some(val()?.parse().map_err(|_| "bad --guest-generation")?);
            }
            "--guest-firmware" => meta.guest_firmware = Some(val()?),
            "--nic-type" => {
                meta.nic_type = Some(match val()?.as_str() {
                    "legacy" => NicType::Legacy,
                    "synthetic" => NicType::Synthetic,
                    _ => return Err("--nic-type is legacy or synthetic".into()),
                });
            }
            "--source" => meta.sources.push(val()?),
            other => return Err(format!("unknown argument {other}")),
        }
    }
    let input = input.ok_or("--in is required")?;
    let output = output.ok_or("--out is required")?;
    let client_mac = mac.ok_or("--client-mac is required")?;
    let bytes = std::fs::read(&input).map_err(|e| format!("{input}: {e}"))?;
    let (fx, report) =
        from_capture(&bytes, &ConvertOptions { client_mac, meta }).map_err(|e| e.to_string())?;
    let text = write(&fx).map_err(|e| e.to_string())?;
    if std::path::Path::new(&output).exists() {
        return Err(format!(
            "{output} exists; fixtures are never overwritten, choose a new name"
        ));
    }
    std::fs::write(&output, text).map_err(|e| format!("{output}: {e}"))?;
    eprintln!(
        "wrote {output}: {} packets, {} records skipped",
        fx.packets.len(),
        report.skipped
    );
    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("pcap2fixture: {e}");
            ExitCode::FAILURE
        }
    }
}
