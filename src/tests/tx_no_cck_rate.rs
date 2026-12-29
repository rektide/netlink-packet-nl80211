// SPDX-License-Identifier: MIT

// Independent wire-format tests for `NL80211_ATTR_TX_NO_CCK_RATE` (135 /
// 0x0087), derived from:
// - Linux kernel `torvalds/linux` @ `66498c75b4f8`:
//   `include/uapi/linux/nl80211.h` (`NL80211_ATTR_TX_NO_CCK_RATE = 135`) and
//   `net/wireless/nl80211.c:864,14814-14847` (`NLA_FLAG`, parsed with
//   `nla_get_flag`).
// - hostap `54c092868`:
//   `src/drivers/driver_nl80211.c:10007-10019,10089-10092,10142-10150`
//   (synchronized NAN `CMD_FRAME` transmission: `WDEV`, `TX_NO_CCK_RATE`,
//   `FRAME`, explicitly omitting frequency, duration, `OFFCHANNEL_TX_OK`, and
//   `DONT_WAIT_FOR_ACK`).

use netlink_packet_core::{
    DefaultNla, EmitWriter, Emitable, Nla, NlaBuffer, Parseable,
    ParseableParametrized,
};
use netlink_packet_generic::GenlHeader;

use crate::{Nl80211Attr, Nl80211Command, Nl80211Message};

const NL80211_ATTR_WIPHY_FREQ: u16 = 38;
const NL80211_ATTR_DURATION: u16 = 87;
const NL80211_ATTR_OFFCHANNEL_TX_OK: u16 = 108;
const NL80211_ATTR_TX_NO_CCK_RATE: u16 = 135;
const NL80211_ATTR_DONT_WAIT_FOR_ACK: u16 = 142;
const NL80211_ATTR_WIPHY_FREQ_OFFSET: u16 = 290;

// Independently constructed 30-byte IEEE 802.11 Public Action NAN SDF frame
// header + prefix (duration=0, seq_ctrl=0, A1=NAN multicast, A2=local NMI,
// A3=cluster ID, body=Public Action NAN SDF prefix 04 09 50 6f 9a 13).
const NAN_SDF_FRAME: [u8; 30] = [
    0xd0, 0x00, 0x00, 0x00, // Frame Control (Action), Duration (0)
    0x51, 0x6f, 0x9a, 0x01, 0x00, 0x00, // A1: NAN multicast
    0x02, 0x00, 0x00, 0x00, 0x00, 0x01, // A2: local NMI
    0x50, 0x6f, 0x9a, 0x01, 0x00, 0x01, // A3: NAN cluster ID
    0x00, 0x00, // Sequence Control (0)
    0x04, 0x09, 0x50, 0x6f, 0x9a, 0x13, // Public Action: NAN SDF
];

#[test]
fn test_tx_no_cck_rate_zero_payload_flag() {
    // nla_len = 4 (header only, zero payload), nla_type = 135 (0x0087)
    let raw = [0x04, 0x00, 0x87, 0x00];
    let attr = Nl80211Attr::TxNoCckRate;

    assert_eq!(attr.kind(), NL80211_ATTR_TX_NO_CCK_RATE);

    let parsed = Nl80211Attr::parse(&NlaBuffer::new(&raw).unwrap()).unwrap();
    assert_eq!(parsed, attr);

    let mut value_buf = Vec::new();
    attr.emit_value(&mut EmitWriter::new(&mut value_buf))
        .unwrap();
    assert!(value_buf.is_empty());

    let mut emitted = Vec::new();
    attr.emit(&mut emitted).unwrap();
    assert_eq!(emitted, raw);
}

#[test]
fn test_tx_no_cck_rate_presence_vs_omission_roundtrip() {
    let header = GenlHeader::parse(&[0x3b, 0x01, 0x00, 0x00]).unwrap();
    let wdev = 0x0000_0001_0000_0002u64;

    // Independent K0/H0-shaped CMD_FRAME bytes (omitting TX_NO_CCK_RATE):
    // WDEV (type=153/0x0099, len=12) + FRAME (type=51/0x0033, len=34, padded
    // to 36).
    #[rustfmt::skip]
    let raw_omitted: Vec<u8> = vec![
        // NL80211_ATTR_WDEV = 0x0000_0001_0000_0002
        0x0c, 0x00, 0x99, 0x00,
        0x02, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,
        // NL80211_ATTR_FRAME (30-byte payload, nla_len = 34 = 0x0022, +2 pad)
        0x22, 0x00, 0x33, 0x00,
        0xd0, 0x00, 0x00, 0x00,
        0x51, 0x6f, 0x9a, 0x01, 0x00, 0x00,
        0x02, 0x00, 0x00, 0x00, 0x00, 0x01,
        0x50, 0x6f, 0x9a, 0x01, 0x00, 0x01,
        0x00, 0x00,
        0x04, 0x09, 0x50, 0x6f, 0x9a, 0x13,
        0x00, 0x00,
    ];

    // Independent H0 synchronized CMD_FRAME bytes
    // (driver_nl80211.c:10007-10019): WDEV + TX_NO_CCK_RATE (len=4,
    // type=135/0x0087) + FRAME.
    #[rustfmt::skip]
    let raw_present: Vec<u8> = vec![
        // NL80211_ATTR_WDEV = 0x0000_0001_0000_0002
        0x0c, 0x00, 0x99, 0x00,
        0x02, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,
        // NL80211_ATTR_TX_NO_CCK_RATE (zero-payload flag)
        0x04, 0x00, 0x87, 0x00,
        // NL80211_ATTR_FRAME (30-byte payload, nla_len = 34 = 0x0022, +2 pad)
        0x22, 0x00, 0x33, 0x00,
        0xd0, 0x00, 0x00, 0x00,
        0x51, 0x6f, 0x9a, 0x01, 0x00, 0x00,
        0x02, 0x00, 0x00, 0x00, 0x00, 0x01,
        0x50, 0x6f, 0x9a, 0x01, 0x00, 0x01,
        0x00, 0x00,
        0x04, 0x09, 0x50, 0x6f, 0x9a, 0x13,
        0x00, 0x00,
    ];

    let msg_omitted =
        Nl80211Message::parse_with_param(&raw_omitted, header).unwrap();
    assert_eq!(msg_omitted.cmd, Nl80211Command::Frame);
    assert_eq!(
        msg_omitted.attributes,
        vec![
            Nl80211Attr::Wdev(wdev),
            Nl80211Attr::Frame(NAN_SDF_FRAME.to_vec()),
        ]
    );
    assert!(!msg_omitted.attributes.contains(&Nl80211Attr::TxNoCckRate));

    let mut emitted_omitted = Vec::new();
    msg_omitted.emit(&mut emitted_omitted).unwrap();
    assert_eq!(emitted_omitted, raw_omitted);

    let msg_present =
        Nl80211Message::parse_with_param(&raw_present, header).unwrap();
    assert_eq!(msg_present.cmd, Nl80211Command::Frame);
    assert_eq!(
        msg_present.attributes,
        vec![
            Nl80211Attr::Wdev(wdev),
            Nl80211Attr::TxNoCckRate,
            Nl80211Attr::Frame(NAN_SDF_FRAME.to_vec()),
        ]
    );
    assert!(msg_present.attributes.contains(&Nl80211Attr::TxNoCckRate));
    assert_eq!(raw_present.len() - raw_omitted.len(), 4);

    // Synchronized NAN CMD_FRAME explicitly omits frequency, duration (even 0),
    // off-channel TX permission, and DONT_WAIT_FOR_ACK.
    for forbidden_kind in [
        NL80211_ATTR_WIPHY_FREQ,
        NL80211_ATTR_WIPHY_FREQ_OFFSET,
        NL80211_ATTR_DURATION,
        NL80211_ATTR_OFFCHANNEL_TX_OK,
        NL80211_ATTR_DONT_WAIT_FOR_ACK,
    ] {
        assert!(
            msg_present
                .attributes
                .iter()
                .all(|attr| attr.kind() != forbidden_kind),
            "unexpected attribute kind {forbidden_kind} in synchronized \
             CMD_FRAME"
        );
    }

    let mut emitted_present = Vec::new();
    msg_present.emit(&mut emitted_present).unwrap();
    assert_eq!(emitted_present, raw_present);
}

#[test]
fn test_tx_no_cck_rate_retains_unrelated_and_unknown_attributes() {
    let header = GenlHeader::parse(&[0x3b, 0x01, 0x00, 0x00]).unwrap();

    // Mix known (WDEV, TX_NO_CCK_RATE, FRAME) and unknown/unmodeled attributes
    // (0x02ff with non-4-byte-aligned 3-byte value; 0x0300 zero-length flag)
    // in arbitrary order and verify lossless parse + fallible emit round-trip.
    #[rustfmt::skip]
    let raw: Vec<u8> = vec![
        // NL80211_ATTR_WDEV = 7
        0x0c, 0x00, 0x99, 0x00,
        0x07, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        // Unknown attribute 0x02ff (len=7, 3-byte payload + 1 pad byte)
        0x07, 0x00, 0xff, 0x02,
        0xde, 0xad, 0xbe, 0x00,
        // NL80211_ATTR_FRAME (4-byte minimal payload)
        0x08, 0x00, 0x33, 0x00,
        0xd0, 0x00, 0x00, 0x00,
        // NL80211_ATTR_TX_NO_CCK_RATE (zero-payload flag)
        0x04, 0x00, 0x87, 0x00,
        // Unknown zero-length attribute 0x0300
        0x04, 0x00, 0x00, 0x03,
    ];

    let msg = Nl80211Message::parse_with_param(&raw, header).unwrap();
    assert_eq!(
        msg,
        Nl80211Message::new(
            Nl80211Command::Frame,
            vec![
                Nl80211Attr::Wdev(7),
                Nl80211Attr::Other(DefaultNla::new(
                    0x02ff,
                    vec![0xde, 0xad, 0xbe],
                )),
                Nl80211Attr::Frame(vec![0xd0, 0x00, 0x00, 0x00]),
                Nl80211Attr::TxNoCckRate,
                Nl80211Attr::Other(DefaultNla::new(0x0300, vec![])),
            ],
        )
    );

    let mut emitted = Vec::new();
    msg.emit(&mut emitted).unwrap();
    assert_eq!(emitted, raw);
}
