// SPDX-License-Identifier: MIT

// Authoritative, hand-built NAN configuration and band-array attributes from
// Linux commit 66498c75b4f8017f62d720d9b59675bdf3abce91. These literals do
// not use this crate's encoder to derive either attribute numbers or layout.
//
// The pinned UAPI calls the extended configuration children
// `NL80211_NAN_CONF_*`. Master preference and bands remain separate top-level
// `NL80211_ATTR_*` values rather than children of `NL80211_ATTR_NAN_CONFIG`.

use netlink_packet_core::{DefaultNla, Emitable, NlaBuffer, Parseable};

use super::assert_attributes_fixture;
use crate::{
    Nl80211Attr, Nl80211BandType, Nl80211BandTypes, Nl80211NanBandConfig,
    Nl80211NanBandConfigAttr, Nl80211NanConfigAttr,
};

#[test]
fn nan_start_configuration_absent_vs_empty_vs_notify_dw() {
    // Provenance: include/uapi/linux/nl80211.h:1085-1095,2622-2633,
    // 3045-3049,3582-3585,3750-3752,7834-7845 and
    // net/wireless/nl80211.c:958-960, 16543-16603,16708-16714. The kernel
    // distinguishes omitted NAN_CONFIG (jumps past nested parsing), empty
    // NAN_CONFIG (enters nested config path with no children), and NAN_CONFIG
    // carrying NOTIFY_DW (8).
    let absent_raw = vec![
        0x0c, 0x00, 0x99, 0x00, 0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01,
        0x05, 0x00, 0xee, 0x00, 0x7f, 0x00, 0x00, 0x00, 0x08, 0x00, 0xef, 0x00,
        0x01, 0x00, 0x00, 0x00,
    ];
    let absent_expected = vec![
        Nl80211Attr::Wdev(0x0102_0304_0506_0708),
        Nl80211Attr::NanMasterPreference(0x7f),
        Nl80211Attr::Bands(Nl80211BandTypes::Band2GHz),
    ];
    assert_attributes_fixture(absent_expected.clone(), &absent_raw);

    let empty_raw = vec![
        0x0c, 0x00, 0x99, 0x00, 0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01,
        0x05, 0x00, 0xee, 0x00, 0x7f, 0x00, 0x00, 0x00, 0x04, 0x00, 0x56, 0x81,
    ];
    let empty_expected = vec![
        Nl80211Attr::Wdev(0x0102_0304_0506_0708),
        Nl80211Attr::NanMasterPreference(0x7f),
        Nl80211Attr::NanConfig(Vec::new()),
    ];
    assert_attributes_fixture(empty_expected.clone(), &empty_raw);

    let notify_dw_raw = vec![
        0x0c, 0x00, 0x99, 0x00, 0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01,
        0x05, 0x00, 0xee, 0x00, 0x7f, 0x00, 0x00, 0x00, 0x08, 0x00, 0x56, 0x81,
        0x04, 0x00, 0x08, 0x00,
    ];
    let notify_dw_expected = vec![
        Nl80211Attr::Wdev(0x0102_0304_0506_0708),
        Nl80211Attr::NanMasterPreference(0x7f),
        Nl80211Attr::NanConfig(vec![
            Nl80211NanConfigAttr::NotifyDiscoveryWindow,
        ]),
    ];
    assert_attributes_fixture(notify_dw_expected.clone(), &notify_dw_raw);

    assert_ne!(absent_expected, empty_expected);
    assert_ne!(empty_expected, notify_dw_expected);
    assert_ne!(absent_expected, notify_dw_expected);
}

#[test]
fn nan_config_with_all_non_array_children() {
    // Provenance: include/uapi/linux/nl80211.h:7800-7848 and
    // net/wireless/nl80211.c:673-689,16584-16664. This hand-built
    // NAN_CONFIG=342 nest includes every non-array child and intentionally
    // omits the optional band-config array.
    let raw = vec![
        0x40, 0x00, 0x56, 0x81, 0x0a, 0x00, 0x01, 0x00, 0x50, 0x6f, 0x9a, 0x01,
        0x12, 0x34, 0x00, 0x00, 0x07, 0x00, 0x02, 0x00, 0x12, 0x00, 0x00, 0x00,
        0x0a, 0x00, 0x03, 0x00, 0xdd, 0x04, 0x00, 0x11, 0x22, 0x33, 0x00, 0x00,
        0x06, 0x00, 0x05, 0x00, 0x34, 0x12, 0x00, 0x00, 0x06, 0x00, 0x06, 0x00,
        0x64, 0x00, 0x00, 0x00, 0x05, 0x00, 0x07, 0x00, 0x64, 0x00, 0x00, 0x00,
        0x04, 0x00, 0x08, 0x00,
    ];
    let expected = Nl80211Attr::NanConfig(vec![
        Nl80211NanConfigAttr::ClusterId([0x50, 0x6f, 0x9a, 0x01, 0x12, 0x34]),
        Nl80211NanConfigAttr::ExtraAttributes(vec![0x12, 0x00, 0x00]),
        Nl80211NanConfigAttr::VendorElements(vec![
            0xdd, 0x04, 0x00, 0x11, 0x22, 0x33,
        ]),
        Nl80211NanConfigAttr::ScanPeriod(0x1234),
        Nl80211NanConfigAttr::ScanDwellTime(100),
        Nl80211NanConfigAttr::DiscoveryBeaconInterval(100),
        Nl80211NanConfigAttr::NotifyDiscoveryWindow,
    ]);

    assert_attributes_fixture(vec![expected], &raw);
}

#[test]
fn nan_config_with_one_minimal_band_entry() {
    // Provenance: include/uapi/linux/nl80211.h:7750-7798,7813-7815 and
    // net/wireless/nl80211.c:655-663,682-683,16619-16647. BAND_CONFIGS is
    // nested, and its single index-1 array entry is independently nested;
    // only the mandatory per-entry BAND child is present.
    let raw = vec![
        0x14, 0x00, 0x56, 0x81, 0x10, 0x00, 0x04, 0x80, 0x0c, 0x00, 0x01, 0x80,
        0x05, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];
    let expected = Nl80211Attr::NanConfig(vec![
        Nl80211NanConfigAttr::BandConfigs(vec![Nl80211NanBandConfig::new(
            1,
            vec![Nl80211NanBandConfigAttr::Band(Nl80211BandType::Band2GHz)],
        )]),
    ]);

    assert_attributes_fixture(vec![expected], &raw);
}

#[test]
fn nan_config_with_indexed_two_band_array() {
    // Provenance: include/uapi/linux/nl80211.h:1116-1127,2622-2633,
    // 5960-5979,7750-7848 and net/wireless/nl80211.c:655-689,
    // 16474-16540,16554-16647. This valid CHANGE_NAN_CONFIG attribute region
    // uses top-level BANDS, then index-1 2.4 GHz and index-2 5 GHz entries.
    let raw = vec![
        0x0c, 0x00, 0x99, 0x00, 0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01,
        0x08, 0x00, 0xef, 0x00, 0x03, 0x00, 0x00, 0x00, 0x5c, 0x00, 0x56, 0x81,
        0x58, 0x00, 0x04, 0x80, 0x24, 0x00, 0x01, 0x80, 0x05, 0x00, 0x01, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x05, 0x00, 0x03, 0x00, 0xc9, 0x00, 0x00, 0x00,
        0x05, 0x00, 0x04, 0x00, 0xba, 0x00, 0x00, 0x00, 0x05, 0x00, 0x05, 0x00,
        0x03, 0x00, 0x00, 0x00, 0x30, 0x00, 0x02, 0x80, 0x05, 0x00, 0x01, 0x00,
        0x01, 0x00, 0x00, 0x00, 0x06, 0x00, 0x02, 0x00, 0x64, 0x14, 0x00, 0x00,
        0x05, 0x00, 0x03, 0x00, 0xce, 0x00, 0x00, 0x00, 0x05, 0x00, 0x04, 0x00,
        0xbf, 0x00, 0x00, 0x00, 0x05, 0x00, 0x05, 0x00, 0x02, 0x00, 0x00, 0x00,
        0x04, 0x00, 0x06, 0x00,
    ];
    let expected = vec![
        Nl80211Attr::Wdev(0x0102_0304_0506_0708),
        Nl80211Attr::Bands(
            Nl80211BandTypes::Band2GHz | Nl80211BandTypes::Band5GHz,
        ),
        Nl80211Attr::NanConfig(vec![Nl80211NanConfigAttr::BandConfigs(vec![
            Nl80211NanBandConfig::new(
                1,
                vec![
                    Nl80211NanBandConfigAttr::Band(Nl80211BandType::Band2GHz),
                    Nl80211NanBandConfigAttr::RssiClose(-55),
                    Nl80211NanBandConfigAttr::RssiMiddle(-70),
                    Nl80211NanBandConfigAttr::WakeDiscoveryWindow(3),
                ],
            ),
            Nl80211NanBandConfig::new(
                2,
                vec![
                    Nl80211NanBandConfigAttr::Band(Nl80211BandType::Band5GHz),
                    Nl80211NanBandConfigAttr::Frequency(5220),
                    Nl80211NanBandConfigAttr::RssiClose(-50),
                    Nl80211NanBandConfigAttr::RssiMiddle(-65),
                    Nl80211NanBandConfigAttr::WakeDiscoveryWindow(2),
                    Nl80211NanBandConfigAttr::DisableScan,
                ],
            ),
        ])]),
    ];

    assert_attributes_fixture(expected, &raw);
}

#[test]
fn nan_config_preserves_unknown_ordered_children() {
    // Hand-built wire bytes with unknown children placed before and after known
    // children inside both NL80211_ATTR_NAN_CONFIG and its band entry.
    let raw = vec![
        0x38, 0x00, 0x56, 0x81, 0x06, 0x00, 0x2a, 0x00, 0xca, 0xfe, 0x00, 0x00,
        0x20, 0x00, 0x04, 0x80, 0x1c, 0x00, 0x01, 0x80, 0x05, 0x00, 0x01, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x06, 0x00, 0x63, 0x00, 0xfe, 0xed, 0x00, 0x00,
        0x05, 0x00, 0x05, 0x00, 0x02, 0x00, 0x00, 0x00, 0x04, 0x00, 0x08, 0x00,
        0x05, 0x00, 0x2b, 0x00, 0x07, 0x00, 0x00, 0x00,
    ];
    let expected = vec![Nl80211Attr::NanConfig(vec![
        Nl80211NanConfigAttr::Other(DefaultNla::new(42, vec![0xca, 0xfe])),
        Nl80211NanConfigAttr::BandConfigs(vec![Nl80211NanBandConfig::new(
            1,
            vec![
                Nl80211NanBandConfigAttr::Band(Nl80211BandType::Band2GHz),
                Nl80211NanBandConfigAttr::Other(DefaultNla::new(
                    99,
                    vec![0xfe, 0xed],
                )),
                Nl80211NanBandConfigAttr::WakeDiscoveryWindow(2),
            ],
        )]),
        Nl80211NanConfigAttr::NotifyDiscoveryWindow,
        Nl80211NanConfigAttr::Other(DefaultNla::new(43, vec![0x07])),
    ])];

    assert_attributes_fixture(expected, &raw);
}

#[test]
fn nan_config_rejects_malformed_widths_truncation_and_invalid_band_emit() {
    let wrap_nla = |kind: u16, payload: &[u8]| -> Vec<u8> {
        let len = (4 + payload.len()) as u16;
        let mut out = Vec::new();
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&kind.to_le_bytes());
        out.extend_from_slice(payload);
        while out.len() % 4 != 0 {
            out.push(0);
        }
        out
    };
    let parse_top =
        |raw: &[u8]| Nl80211Attr::parse(&NlaBuffer::new(raw).unwrap());
    let parse_cfg_child =
        |child: &[u8]| parse_top(&wrap_nla(342 | 0x8000, child));
    let parse_band_child = |band_child: &[u8]| {
        let entry = wrap_nla(1 | 0x8000, band_child);
        let list = wrap_nla(4 | 0x8000, &entry);
        parse_cfg_child(&list)
    };

    // NL80211_ATTR_NAN_MASTER_PREF (238) expects a single u8.
    assert!(parse_top(&wrap_nla(238, &[])).is_err());
    assert!(parse_top(&wrap_nla(238, &[1, 2])).is_err());

    // Malformed widths inside NL80211_ATTR_NAN_CONFIG:
    // CLUSTER_ID, SCAN_PERIOD, SCAN_DWELL_TIME, DISCOVERY_BEACON_INTERVAL.
    assert!(parse_cfg_child(&wrap_nla(1, &[0; 5])).is_err());
    assert!(parse_cfg_child(&wrap_nla(1, &[0; 7])).is_err());
    assert!(parse_cfg_child(&wrap_nla(5, &[0x01])).is_err());
    assert!(parse_cfg_child(&wrap_nla(6, &[0x01])).is_err());
    assert!(parse_cfg_child(&wrap_nla(7, &[])).is_err());
    assert!(parse_cfg_child(&[0x08, 0x00, 0x05, 0x00, 0x01]).is_err());

    // Malformed widths inside NL80211_NAN_CONF_BAND_CONFIGS entries:
    // BAND, FREQ, RSSI_CLOSE, RSSI_MIDDLE, WAKE_DW, and truncated inner NLA.
    assert!(parse_band_child(&wrap_nla(1, &[])).is_err());
    assert!(parse_band_child(&wrap_nla(1, &[0, 1])).is_err());
    assert!(parse_band_child(&wrap_nla(2, &[0x64])).is_err());
    assert!(parse_band_child(&wrap_nla(3, &[])).is_err());
    assert!(parse_band_child(&wrap_nla(4, &[])).is_err());
    assert!(parse_band_child(&wrap_nla(5, &[])).is_err());
    assert!(parse_band_child(&[0x08, 0x00, 0x02, 0x00, 0x01]).is_err());

    // Fallible EmitWriter rejects out-of-range u16 band values instead of
    // silently truncating to u8.
    let invalid_band = Nl80211Attr::NanConfig(vec![
        Nl80211NanConfigAttr::BandConfigs(vec![Nl80211NanBandConfig::new(
            1,
            vec![Nl80211NanBandConfigAttr::Band(Nl80211BandType::Other(256))],
        )]),
    ]);
    let mut out = Vec::new();
    assert!(vec![invalid_band].as_slice().emit(&mut out).is_err());
}
