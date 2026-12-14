//! ROADMAP `dhcp4.options.core`: typed accessors for the options a boot exchange needs, through
//! the public API and a decoded wire message.

use std::net::Ipv4Addr;

use pxekit_dhcp::v4::{BootOptions, Message, Op, Options, code};

const A: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
const B: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 2);

fn with(c: u8, v: &[u8]) -> Options {
    let mut o = Options::new();
    o.set(c, v);
    o
}

#[test]
fn every_boot_option_is_read_with_its_type_from_a_decoded_message() {
    let mut m = Message::new(Op::Request);
    let o = &mut m.options;
    o.set(code::SUBNET_MASK, [255, 255, 255, 0]);
    o.set(code::ROUTER, [192, 0, 2, 1, 192, 0, 2, 2]);
    o.set(code::DNS, [192, 0, 2, 2, 192, 0, 2, 1]);
    o.set(code::REQUESTED_IP, [192, 0, 2, 1]);
    o.set(code::LEASE_TIME, [1, 2, 3, 4]);
    o.set(code::SERVER_ID, [192, 0, 2, 2]);
    o.set(code::PARAM_REQUEST_LIST, [1, 3, 66, 67]);
    o.set(code::MAX_MESSAGE_SIZE, [0x05, 0xc0]);
    o.set(code::VENDOR_CLASS, *b"PXEClient");
    o.set(code::CLIENT_ID, [1, 2, 3]);
    o.set(code::TFTP_SERVER_NAME, *b"tftp.example");
    o.set(code::BOOTFILE_NAME, *b"snp.efi");

    let o = Message::decode(&m.encode(1472).unwrap()).unwrap().options;
    assert_eq!(o.subnet_mask(), Some(Ipv4Addr::new(255, 255, 255, 0)));
    assert_eq!(o.routers(), Some(vec![A, B]));
    assert_eq!(o.dns_servers(), Some(vec![B, A]));
    assert_eq!(o.requested_address(), Some(A));
    assert_eq!(o.lease_time(), Some(0x0102_0304));
    assert_eq!(o.server_identifier(), Some(B));
    assert_eq!(o.parameter_request_list(), Some(&[1, 3, 66, 67][..]));
    assert_eq!(o.maximum_message_size(), Some(1472));
    assert_eq!(o.vendor_class_identifier(), Some(&b"PXEClient"[..]));
    assert_eq!(o.client_identifier(), Some(&[1, 2, 3][..]));
    assert_eq!(o.tftp_server_name(), Some(&b"tftp.example"[..]));
    assert_eq!(o.bootfile_name(), Some(&b"snp.efi"[..]));
}

#[test]
fn absent_options_read_as_none() {
    let o = Options::new();
    assert_eq!(o.subnet_mask(), None);
    assert_eq!(o.routers(), None);
    assert_eq!(o.dns_servers(), None);
    assert_eq!(o.requested_address(), None);
    assert_eq!(o.lease_time(), None);
    assert_eq!(o.server_identifier(), None);
    assert_eq!(o.parameter_request_list(), None);
    assert_eq!(o.maximum_message_size(), None);
    assert_eq!(o.vendor_class_identifier(), None);
    assert_eq!(o.client_identifier(), None);
    assert_eq!(o.tftp_server_name(), None);
    assert_eq!(o.bootfile_name(), None);
}

#[test]
fn a_wrong_length_reads_as_none_and_the_raw_bytes_remain() {
    for n in [0usize, 3, 5] {
        let v = vec![1u8; n];
        assert_eq!(with(code::SUBNET_MASK, &v).subnet_mask(), None, "{n}");
        assert_eq!(with(code::REQUESTED_IP, &v).requested_address(), None);
        assert_eq!(with(code::LEASE_TIME, &v).lease_time(), None, "{n}");
        assert_eq!(with(code::SERVER_ID, &v).server_identifier(), None);
        assert_eq!(with(code::ROUTER, &v).routers(), None, "{n}");
        assert_eq!(with(code::DNS, &v).dns_servers(), None, "{n}");
        assert_eq!(with(code::ROUTER, &v).get(code::ROUTER), Some(&v[..]));
    }
    for n in [1usize, 3] {
        let v = vec![6u8; n];
        assert_eq!(
            with(code::MAX_MESSAGE_SIZE, &v).maximum_message_size(),
            None,
            "{n}"
        );
    }
    assert_eq!(
        with(code::PARAM_REQUEST_LIST, &[]).parameter_request_list(),
        None
    );
    assert_eq!(
        with(code::VENDOR_CLASS, &[]).vendor_class_identifier(),
        None
    );
    assert_eq!(with(code::CLIENT_ID, &[1]).client_identifier(), None);
    assert_eq!(
        with(code::CLIENT_ID, &[1, 2]).client_identifier(),
        Some(&[1, 2][..])
    );
}

#[test]
fn a_maximum_message_size_under_576_is_not_a_legal_value() {
    let size = |v: u16| with(code::MAX_MESSAGE_SIZE, &v.to_be_bytes()).maximum_message_size();
    assert_eq!(size(575), None);
    assert_eq!(size(576), Some(576));
    assert_eq!(size(u16::MAX), Some(u16::MAX));
}

#[test]
fn trailing_nulls_are_deleted_from_the_text_options_only() {
    let o = with(code::BOOTFILE_NAME, b"a.efi\0\0");
    assert_eq!(o.bootfile_name(), Some(&b"a.efi"[..]));
    let o = with(code::TFTP_SERVER_NAME, b"srv\0");
    assert_eq!(o.tftp_server_name(), Some(&b"srv"[..]));
    assert_eq!(with(code::BOOTFILE_NAME, b"\0").bootfile_name(), None);
    // Vendor class and client identifier are not NVT ASCII text: kept as sent.
    assert_eq!(
        with(code::VENDOR_CLASS, b"x\0").vendor_class_identifier(),
        Some(&b"x\0"[..])
    );
    assert_eq!(
        with(code::CLIENT_ID, &[1, 0]).client_identifier(),
        Some(&[1, 0][..])
    );
}
