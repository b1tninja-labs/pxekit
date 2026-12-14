//! ROADMAP `dhcp6.duid`: DUID-LLT, DUID-EN, DUID-LL and DUID-UUID decode and encode through the
//! API this crate re-exports from `dhcpkit`, and a DUID is compared as opaque bytes.

use pxekit_dhcp::v6::{Duid, DuidView, Message, MessageDuid, MessageType, code};

#[test]
fn the_four_duid_types_decode_and_encode() {
    let mac = [2, 0, 0, 0, 0, 1];
    let uuid = [7u8; 16];
    let cases = [
        (
            Duid::llt(1, 0x0102_0304, &mac).unwrap(),
            [&[0, 1, 0, 1, 1, 2, 3, 4][..], &mac].concat(),
        ),
        (
            Duid::en(32473, b"abc").unwrap(),
            vec![0, 2, 0, 0, 0x7e, 0xd9, b'a', b'b', b'c'],
        ),
        (
            Duid::ll(1, &mac).unwrap(),
            [&[0, 3, 0, 1][..], &mac].concat(),
        ),
        (Duid::uuid(uuid), [&[0, 4][..], &uuid].concat()),
    ];
    for (built, wire) in cases {
        assert_eq!(built.as_bytes(), wire);
        let read = Duid::decode(&wire).unwrap();
        assert_eq!(read, built);
        match (read.duid_type(), read.view().unwrap()) {
            (
                1,
                DuidView::Llt {
                    hardware_type,
                    time,
                    link_layer,
                },
            ) => {
                assert_eq!(
                    (hardware_type, time, link_layer),
                    (1, 0x0102_0304, &mac[..])
                );
            }
            (2, DuidView::En { .. }) | (3, DuidView::Ll { .. }) | (4, DuidView::Uuid(..)) => {}
            other => panic!("{other:?}"),
        }
    }
}

#[test]
fn a_duid_is_compared_as_opaque_bytes() {
    // The same link-layer address under two types is two identifiers, and an unknown type is
    // still an identifier.
    let ll = Duid::ll(1, &[1, 2, 3, 4, 5, 6]).unwrap();
    let llt = Duid::llt(1, 0, &[1, 2, 3, 4, 5, 6]).unwrap();
    assert_ne!(ll, llt);
    let unknown = Duid::decode(&[0xfe, 0, 9]).unwrap();
    assert!(unknown.view().is_none());
    assert_eq!(unknown, Duid::decode(&[0xfe, 0, 9]).unwrap());
    assert_ne!(unknown, Duid::decode(&[0xfe, 0, 8]).unwrap());
}

#[test]
fn a_message_carries_the_identifier_unaltered() {
    let mut m = Message::new(MessageType::Solicit, [1, 2, 3]);
    let duid = Duid::ll(1, &[1, 2, 3, 4, 5, 6]).unwrap();
    m.set_client_duid(&duid);
    let back = Message::decode(&m.encode().unwrap()).unwrap();
    assert_eq!(back.client_duid().unwrap(), Some(duid.clone()));
    assert_eq!(back.get(code::CLIENTID), Some(duid.as_bytes()));
    assert_eq!(back.server_duid().unwrap(), None);
}
