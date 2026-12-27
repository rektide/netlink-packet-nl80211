// SPDX-License-Identifier: MIT

// Management-frame wire fixtures transcribed from the pinned kernel sources
// (torvalds/linux 66498c75b4f8):
//
//   * include/uapi/linux/nl80211.h — enum nl80211_commands (REGISTER_FRAME=58,
//     FRAME=59, FRAME_TX_STATUS=60), enum nl80211_attrs (DURATION=87,
//     DONT_WAIT_FOR_ACK=142, RX_SIGNAL_DBM=151, RXMGMT_FLAGS=188,
//     RECEIVE_MULTICAST=289), and enum nl80211_rxmgmt_flags (ANSWERED=1<<0,
//     EXTERNAL_AUTH=1<<1).
//   * net/wireless/nl80211.c       — nl80211_policy (lines 821, 871, 1008),
//     nl80211_register_mgmt (14706-14762), nl80211_tx_mgmt (14764-14870),
//     nl80211_send_mgmt (21988-22037), nl80211_frame_tx_status (22039-22095).
//
// Hand-built by modeling nla_put independently of crate emission. Every test
// checks both Parseable decoding and fallible EmitWriter emission.

use netlink_packet_core::{
    DefaultNla, EmitWriter, Emitable, Nla, NlaBuffer, Parseable,
    ParseableParametrized,
};
use netlink_packet_generic::GenlHeader;

use crate::{
    Ieee80211FrameType, Ieee80211FrameTypeMgmt, Nl80211Attr, Nl80211Command,
    Nl80211Message,
};

fn mgmt_frame_26() -> Vec<u8> {
    vec![
        0xd0, 0x00, 0x00, 0x00, 0x51, 0x6f, 0x9a, 0x01, 0x00, 0x00, 0x02, 0x00,
        0x00, 0x00, 0x01, 0x00, 0x50, 0x6f, 0x9a, 0x01, 0x02, 0x03, 0x10, 0x00,
        0x04, 0x09,
    ]
}

fn mgmt_frame_27() -> Vec<u8> {
    let mut frame = mgmt_frame_26();
    frame.push(0xdd);
    frame
}

fn assert_attr_wire_roundtrip(expected: Nl80211Attr, raw: &[u8]) {
    let parsed = Nl80211Attr::parse(&NlaBuffer::new(raw).unwrap()).unwrap();
    assert_eq!(expected, parsed);

    let mut via_emit = Vec::new();
    expected.emit(&mut via_emit).unwrap();
    assert_eq!(via_emit, raw);

    let mut via_writer = Vec::new();
    expected
        .emit_nested(&mut EmitWriter::new(&mut via_writer))
        .unwrap();
    assert_eq!(via_writer, raw);
}

fn assert_genl_message_roundtrip(expected: Nl80211Message, raw: &[u8]) {
    let header = GenlHeader::parse(&raw[..4]).unwrap();
    let parsed = Nl80211Message::parse_with_param(&raw[4..], header).unwrap();
    assert_eq!(expected, parsed);

    let mut via_emit = Vec::new();
    expected.emit(&mut via_emit).unwrap();
    assert_eq!(via_emit, &raw[4..]);

    let mut via_writer = Vec::new();
    expected
        .emit_value(&mut EmitWriter::new(&mut via_writer))
        .unwrap();
    assert_eq!(via_writer, &raw[4..]);
}

// Individual wire representations of the five management-frame attributes
// (torvalds/linux 66498c75b4f8, include/uapi/linux/nl80211.h lines 3326,
// 3419, 3436, 3497, 3663).
#[test]
fn test_management_frame_individual_attrs_roundtrip() {
    // NL80211_ATTR_DURATION (87 = 0x0057): u32 milliseconds = 100.
    assert_attr_wire_roundtrip(
        Nl80211Attr::Duration(100),
        &[0x08, 0x00, 0x57, 0x00, 0x64, 0x00, 0x00, 0x00],
    );

    // NL80211_ATTR_DONT_WAIT_FOR_ACK (142 = 0x008e): zero-length NLA_FLAG.
    assert_attr_wire_roundtrip(
        Nl80211Attr::DontWaitForAck,
        &[0x04, 0x00, 0x8e, 0x00],
    );

    // NL80211_ATTR_RX_SIGNAL_DBM (151 = 0x0097): signed s32 dBm = -42.
    assert_attr_wire_roundtrip(
        Nl80211Attr::RxSignalDbm(-42),
        &[0x08, 0x00, 0x97, 0x00, 0xd6, 0xff, 0xff, 0xff],
    );

    // NL80211_ATTR_RXMGMT_FLAGS (188 = 0x00bc): u32 bitmask with known
    // ANSWERED (1<<0), EXTERNAL_AUTH (1<<1), and unknown bit 31 retained.
    assert_attr_wire_roundtrip(
        Nl80211Attr::RxMgmtFlags(0x8000_0003),
        &[0x08, 0x00, 0xbc, 0x00, 0x03, 0x00, 0x00, 0x80],
    );

    // NL80211_ATTR_RECEIVE_MULTICAST (289 = 0x0121): zero-length NLA_FLAG.
    assert_attr_wire_roundtrip(
        Nl80211Attr::ReceiveMulticast,
        &[0x04, 0x00, 0x21, 0x01],
    );
}

// Signed negative, zero, and boundary RSSI values for
// NL80211_ATTR_RX_SIGNAL_DBM (151 = 0x0097), verifying two's-complement
// little-endian encoding (nl80211.h:2300, nl80211.c:22015-22016).
#[test]
fn test_rx_signal_dbm_signed_values() {
    let cases: &[(i32, [u8; 8])] = &[
        (-42, [0x08, 0x00, 0x97, 0x00, 0xd6, 0xff, 0xff, 0xff]),
        (-100, [0x08, 0x00, 0x97, 0x00, 0x9c, 0xff, 0xff, 0xff]),
        (-1, [0x08, 0x00, 0x97, 0x00, 0xff, 0xff, 0xff, 0xff]),
        (0, [0x08, 0x00, 0x97, 0x00, 0x00, 0x00, 0x00, 0x00]),
        (i32::MIN, [0x08, 0x00, 0x97, 0x00, 0x00, 0x00, 0x00, 0x80]),
        (i32::MAX, [0x08, 0x00, 0x97, 0x00, 0xff, 0xff, 0xff, 0x7f]),
    ];

    for (dbm, raw) in cases {
        assert_attr_wire_roundtrip(Nl80211Attr::RxSignalDbm(*dbm), raw);
    }
}

// NL80211_CMD_REGISTER_FRAME (58 = 0x3a): nl80211_register_mgmt
// (torvalds/linux 66498c75b4f8, net/wireless/nl80211.c:14706-14762).
// Compares RECEIVE_MULTICAST (289) present vs absent, with 2-byte and 3-byte
// FRAME_MATCH payloads requiring 4-byte NLA zero padding.
#[test]
fn test_register_frame_receive_multicast_present_and_absent() {
    let with_multicast = vec![
        0x3a, 0x01, 0x00, 0x00, 0x0c, 0x00, 0x99, 0x00, 0x02, 0x00, 0x00, 0x00,
        0x01, 0x00, 0x00, 0x00, 0x06, 0x00, 0x65, 0x00, 0xd0, 0x00, 0x00, 0x00,
        0x06, 0x00, 0x5b, 0x00, 0x04, 0x09, 0x00, 0x00, 0x04, 0x00, 0x21, 0x01,
    ];
    let msg_with_multicast = Nl80211Message::new(
        Nl80211Command::RegisterFrame,
        vec![
            Nl80211Attr::Wdev(0x0000_0001_0000_0002),
            Nl80211Attr::FrameType(Ieee80211FrameType::Management(
                Ieee80211FrameTypeMgmt::Action,
            )),
            Nl80211Attr::FrameMatch(vec![0x04, 0x09]),
            Nl80211Attr::ReceiveMulticast,
        ],
    );
    assert_genl_message_roundtrip(msg_with_multicast.clone(), &with_multicast);
    assert!(msg_with_multicast
        .attributes
        .contains(&Nl80211Attr::ReceiveMulticast));

    let without_multicast = vec![
        0x3a, 0x01, 0x00, 0x00, 0x08, 0x00, 0x03, 0x00, 0x07, 0x00, 0x00, 0x00,
        0x06, 0x00, 0x65, 0x00, 0xd0, 0x00, 0x00, 0x00, 0x07, 0x00, 0x5b, 0x00,
        0x04, 0x09, 0x50, 0x00,
    ];
    let msg_without_multicast = Nl80211Message::new(
        Nl80211Command::RegisterFrame,
        vec![
            Nl80211Attr::IfIndex(7),
            Nl80211Attr::FrameType(Ieee80211FrameType::Management(
                Ieee80211FrameTypeMgmt::Action,
            )),
            Nl80211Attr::FrameMatch(vec![0x04, 0x09, 0x50]),
        ],
    );
    assert_genl_message_roundtrip(
        msg_without_multicast.clone(),
        &without_multicast,
    );
    assert!(!msg_without_multicast
        .attributes
        .contains(&Nl80211Attr::ReceiveMulticast));
}

// NL80211_CMD_FRAME (59 = 0x3b) transmit context: nl80211_tx_mgmt
// (torvalds/linux 66498c75b4f8, net/wireless/nl80211.c:14764-14870).
// Compares DURATION (87) + OFFCHANNEL_TX_OK (108) + DONT_WAIT_FOR_ACK (142)
// present vs absent, with a 26-byte FRAME padded by 2 zero bytes.
#[test]
fn test_send_frame_duration_and_dont_wait_for_ack_present_and_absent() {
    let with_options = vec![
        0x3b, 0x01, 0x00, 0x00, 0x0c, 0x00, 0x99, 0x00, 0x02, 0x00, 0x00, 0x00,
        0x01, 0x00, 0x00, 0x00, 0x08, 0x00, 0x26, 0x00, 0x85, 0x09, 0x00, 0x00,
        0x08, 0x00, 0x22, 0x01, 0x00, 0x00, 0x00, 0x00, 0x08, 0x00, 0x57, 0x00,
        0xc8, 0x00, 0x00, 0x00, 0x04, 0x00, 0x6c, 0x00, 0x04, 0x00, 0x8e, 0x00,
        0x1e, 0x00, 0x33, 0x00, 0xd0, 0x00, 0x00, 0x00, 0x51, 0x6f, 0x9a, 0x01,
        0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x01, 0x00, 0x50, 0x6f, 0x9a, 0x01,
        0x02, 0x03, 0x10, 0x00, 0x04, 0x09, 0x00, 0x00,
    ];
    let msg_with_options = Nl80211Message::new(
        Nl80211Command::Frame,
        vec![
            Nl80211Attr::Wdev(0x0000_0001_0000_0002),
            Nl80211Attr::WiphyFreq(2437),
            Nl80211Attr::WiphyFreqOffset(0),
            Nl80211Attr::Duration(200),
            Nl80211Attr::OffchannelTxOk,
            Nl80211Attr::DontWaitForAck,
            Nl80211Attr::Frame(mgmt_frame_26()),
        ],
    );
    assert_genl_message_roundtrip(msg_with_options.clone(), &with_options);
    assert!(msg_with_options
        .attributes
        .contains(&Nl80211Attr::DontWaitForAck));

    let without_options = vec![
        0x3b, 0x01, 0x00, 0x00, 0x0c, 0x00, 0x99, 0x00, 0x02, 0x00, 0x00, 0x00,
        0x01, 0x00, 0x00, 0x00, 0x08, 0x00, 0x26, 0x00, 0x71, 0x16, 0x00, 0x00,
        0x1e, 0x00, 0x33, 0x00, 0xd0, 0x00, 0x00, 0x00, 0x51, 0x6f, 0x9a, 0x01,
        0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x01, 0x00, 0x50, 0x6f, 0x9a, 0x01,
        0x02, 0x03, 0x10, 0x00, 0x04, 0x09, 0x00, 0x00,
    ];
    let msg_without_options = Nl80211Message::new(
        Nl80211Command::Frame,
        vec![
            Nl80211Attr::Wdev(0x0000_0001_0000_0002),
            Nl80211Attr::WiphyFreq(5745),
            Nl80211Attr::Frame(mgmt_frame_26()),
        ],
    );
    assert_genl_message_roundtrip(
        msg_without_options.clone(),
        &without_options,
    );
    assert!(!msg_without_options
        .attributes
        .contains(&Nl80211Attr::DontWaitForAck));
}

// NL80211_CMD_FRAME (59 = 0x3b) RX notification context: nl80211_send_mgmt
// (torvalds/linux 66498c75b4f8, net/wireless/nl80211.c:21988-22037).
// Emission order mirrors nl80211_send_mgmt: WIPHY, optional IFINDEX, WDEV,
// WIPHY_FREQ, WIPHY_FREQ_OFFSET, conditional RX_SIGNAL_DBM (signed negative),
// FRAME (27 bytes + 1 zero pad), conditional RXMGMT_FLAGS (with unknown bit
// 31 retained). Companion non-netdev vector omits IFINDEX, RX_SIGNAL_DBM, and
// RXMGMT_FLAGS.
#[test]
fn test_rx_frame_notification_with_and_without_rssi_and_flags() {
    let rx_full = vec![
        0x3b, 0x01, 0x00, 0x00, 0x08, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00,
        0x08, 0x00, 0x03, 0x00, 0x09, 0x00, 0x00, 0x00, 0x0c, 0x00, 0x99, 0x00,
        0x03, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x08, 0x00, 0x26, 0x00,
        0x85, 0x09, 0x00, 0x00, 0x08, 0x00, 0x22, 0x01, 0xf4, 0x01, 0x00, 0x00,
        0x08, 0x00, 0x97, 0x00, 0xd6, 0xff, 0xff, 0xff, 0x1f, 0x00, 0x33, 0x00,
        0xd0, 0x00, 0x00, 0x00, 0x51, 0x6f, 0x9a, 0x01, 0x00, 0x00, 0x02, 0x00,
        0x00, 0x00, 0x01, 0x00, 0x50, 0x6f, 0x9a, 0x01, 0x02, 0x03, 0x10, 0x00,
        0x04, 0x09, 0xdd, 0x00, 0x08, 0x00, 0xbc, 0x00, 0x03, 0x00, 0x00, 0x80,
    ];
    assert_genl_message_roundtrip(
        Nl80211Message::new(
            Nl80211Command::Frame,
            vec![
                Nl80211Attr::Wiphy(1),
                Nl80211Attr::IfIndex(9),
                Nl80211Attr::Wdev(0x0000_0001_0000_0003),
                Nl80211Attr::WiphyFreq(2437),
                Nl80211Attr::WiphyFreqOffset(500),
                Nl80211Attr::RxSignalDbm(-42),
                Nl80211Attr::Frame(mgmt_frame_27()),
                Nl80211Attr::RxMgmtFlags(0x8000_0003),
            ],
        ),
        &rx_full,
    );

    let rx_minimal = vec![
        0x3b, 0x01, 0x00, 0x00, 0x08, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00,
        0x0c, 0x00, 0x99, 0x00, 0x02, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,
        0x08, 0x00, 0x26, 0x00, 0x85, 0x09, 0x00, 0x00, 0x08, 0x00, 0x22, 0x01,
        0x00, 0x00, 0x00, 0x00, 0x1e, 0x00, 0x33, 0x00, 0xd0, 0x00, 0x00, 0x00,
        0x51, 0x6f, 0x9a, 0x01, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x50, 0x6f, 0x9a, 0x01, 0x02, 0x03, 0x10, 0x00, 0x04, 0x09, 0x00, 0x00,
    ];
    assert_genl_message_roundtrip(
        Nl80211Message::new(
            Nl80211Command::Frame,
            vec![
                Nl80211Attr::Wiphy(1),
                Nl80211Attr::Wdev(0x0000_0001_0000_0002),
                Nl80211Attr::WiphyFreq(2437),
                Nl80211Attr::WiphyFreqOffset(0),
                Nl80211Attr::Frame(mgmt_frame_26()),
            ],
        ),
        &rx_minimal,
    );
}

// NL80211_CMD_FRAME_TX_STATUS (60 = 0x3c): nl80211_frame_tx_status
// (torvalds/linux 66498c75b4f8, net/wireless/nl80211.c:22039-22095).
// Verifies netdev ACK-present vs non-netdev ACK-absent wire envelopes.
#[test]
fn test_frame_tx_status_ack_present_and_absent() {
    let tx_acked = vec![
        0x3c, 0x01, 0x00, 0x00, 0x08, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00,
        0x08, 0x00, 0x03, 0x00, 0x09, 0x00, 0x00, 0x00, 0x0c, 0x00, 0x99, 0x00,
        0x03, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x1e, 0x00, 0x33, 0x00,
        0xd0, 0x00, 0x00, 0x00, 0x51, 0x6f, 0x9a, 0x01, 0x00, 0x00, 0x02, 0x00,
        0x00, 0x00, 0x01, 0x00, 0x50, 0x6f, 0x9a, 0x01, 0x02, 0x03, 0x10, 0x00,
        0x04, 0x09, 0x00, 0x00, 0x0c, 0x00, 0x58, 0x00, 0x88, 0x77, 0x66, 0x55,
        0x44, 0x33, 0x22, 0x11, 0x04, 0x00, 0x5c, 0x00,
    ];
    assert_genl_message_roundtrip(
        Nl80211Message::new(
            Nl80211Command::FrameTxStatus,
            vec![
                Nl80211Attr::Wiphy(1),
                Nl80211Attr::IfIndex(9),
                Nl80211Attr::Wdev(0x0000_0001_0000_0003),
                Nl80211Attr::Frame(mgmt_frame_26()),
                Nl80211Attr::Cookie(0x1122_3344_5566_7788),
                Nl80211Attr::Ack,
            ],
        ),
        &tx_acked,
    );

    let tx_unacked = vec![
        0x3c, 0x01, 0x00, 0x00, 0x08, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00,
        0x0c, 0x00, 0x99, 0x00, 0x02, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,
        0x1f, 0x00, 0x33, 0x00, 0xd0, 0x00, 0x00, 0x00, 0x51, 0x6f, 0x9a, 0x01,
        0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x01, 0x00, 0x50, 0x6f, 0x9a, 0x01,
        0x02, 0x03, 0x10, 0x00, 0x04, 0x09, 0xdd, 0x00, 0x0c, 0x00, 0x58, 0x00,
        0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01,
    ];
    assert_genl_message_roundtrip(
        Nl80211Message::new(
            Nl80211Command::FrameTxStatus,
            vec![
                Nl80211Attr::Wiphy(1),
                Nl80211Attr::Wdev(0x0000_0001_0000_0002),
                Nl80211Attr::Frame(mgmt_frame_27()),
                Nl80211Attr::Cookie(0x0102_0304_0506_0708),
            ],
        ),
        &tx_unacked,
    );
}

// Width and truncation checks for the 32-bit scalar attributes DURATION (87),
// RX_SIGNAL_DBM (151), and RXMGMT_FLAGS (188): 0/1/2/3-byte truncated
// payloads and 5/8-byte oversized payloads must all fail DecodeError, both
// standalone and inside a Genl message.
#[test]
fn test_management_frame_scalar_width_failures() {
    let scalar_kinds: &[u16] = &[87, 151, 188];
    let bad_payloads: &[&[u8]] = &[
        &[],
        &[0x01],
        &[0x01, 0x02],
        &[0x01, 0x02, 0x03],
        &[0x01, 0x02, 0x03, 0x04, 0x05],
        &[0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08],
    ];

    for &kind in scalar_kinds {
        for &payload in bad_payloads {
            let nla_len = (4 + payload.len()) as u16;
            let mut raw = Vec::new();
            raw.extend_from_slice(&nla_len.to_le_bytes());
            raw.extend_from_slice(&kind.to_le_bytes());
            raw.extend_from_slice(payload);
            while raw.len() % 4 != 0 {
                raw.push(0);
            }

            let buf = NlaBuffer::new(&raw).unwrap();
            assert!(
                Nl80211Attr::parse(&buf).is_err(),
                "expected width failure for kind={kind} len={}",
                payload.len()
            );

            let header = GenlHeader {
                cmd: Nl80211Command::Frame.into(),
                version: 1,
            };
            assert!(
                Nl80211Message::parse_with_param(&raw, header).is_err(),
                "expected message parse failure for kind={kind} len={}",
                payload.len()
            );
        }
    }
}

// Upstream flag convention check: DONT_WAIT_FOR_ACK (142) and
// RECEIVE_MULTICAST (289) match existing top-level NLA_FLAG variants (such as
// Ack, OffchannelTxOk, SocketOwner): emit_value writes 0 payload bytes (a
// 4-byte NLA header on the wire) and parse accepts the flag kind as a unit
// variant.
#[test]
fn test_flag_convention_matches_existing_flags() {
    let flags: &[(Nl80211Attr, [u8; 4])] = &[
        (Nl80211Attr::Ack, [0x04, 0x00, 0x5c, 0x00]),
        (Nl80211Attr::OffchannelTxOk, [0x04, 0x00, 0x6c, 0x00]),
        (Nl80211Attr::SocketOwner, [0x04, 0x00, 0xcc, 0x00]),
        (Nl80211Attr::DontWaitForAck, [0x04, 0x00, 0x8e, 0x00]),
        (Nl80211Attr::ReceiveMulticast, [0x04, 0x00, 0x21, 0x01]),
    ];

    for (attr, wire) in flags {
        let mut value_bytes = Vec::new();
        attr.emit_value(&mut EmitWriter::new(&mut value_bytes))
            .unwrap();
        assert!(value_bytes.is_empty());
        assert_attr_wire_roundtrip(attr.clone(), wire);
    }
}

// Unknown future bits in RXMGMT_FLAGS and unmodeled sibling attributes
// (including TX_NO_CCK_RATE=135 which is deliberately out of scope here, and
// odd-length future attributes requiring 1-byte and 3-byte 4-byte NLA zero
// padding) survive parse and fallible EmitWriter re-emission in exact order.
#[test]
fn test_unknown_bits_other_attrs_and_padding_preserved() {
    let raw = vec![
        0x3b, 0x01, 0x00, 0x00, 0x0c, 0x00, 0x99, 0x00, 0x2a, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x08, 0x00, 0x57, 0x00, 0x32, 0x00, 0x00, 0x00,
        0x04, 0x00, 0x87, 0x00, 0x08, 0x00, 0x97, 0x00, 0xb7, 0xff, 0xff, 0xff,
        0x07, 0x00, 0xaa, 0x02, 0xde, 0xad, 0xbe, 0x00, 0x08, 0x00, 0xbc, 0x00,
        0x05, 0x00, 0x00, 0x80, 0x04, 0x00, 0x8e, 0x00, 0x04, 0x00, 0x21, 0x01,
        0x05, 0x00, 0xab, 0x02, 0x7f, 0x00, 0x00, 0x00,
    ];
    let expected = Nl80211Message::new(
        Nl80211Command::Frame,
        vec![
            Nl80211Attr::Wdev(42),
            Nl80211Attr::Duration(50),
            Nl80211Attr::Other(DefaultNla::new(135, Vec::new())),
            Nl80211Attr::RxSignalDbm(-73),
            Nl80211Attr::Other(DefaultNla::new(0x02aa, vec![0xde, 0xad, 0xbe])),
            Nl80211Attr::RxMgmtFlags(0x8000_0005),
            Nl80211Attr::DontWaitForAck,
            Nl80211Attr::ReceiveMulticast,
            Nl80211Attr::Other(DefaultNla::new(0x02ab, vec![0x7f])),
        ],
    );
    assert_genl_message_roundtrip(expected, &raw);
}
