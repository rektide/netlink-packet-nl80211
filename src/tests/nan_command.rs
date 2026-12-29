// SPDX-License-Identifier: MIT

// Authoritative, hand-built synchronized NAN discovery command and event
// messages transcribed from Linux commit
// 66498c75b4f8017f62d720d9b59675bdf3abce91:
//
//   * include/uapi/linux/nl80211.h:1690-1704,3050-3052
//   * net/wireless/nl80211.c:23454-23534 (cfg80211_next_nan_dw_notif,
//     cfg80211_nan_cluster_joined)
//
// Each raw blob starts at the 4-byte Generic Netlink header (`GenlHeader`)
// followed by the message's NLA attributes, matching `src/tests/command.rs`.

use netlink_packet_core::{Emitable, ParseableParametrized};
use netlink_packet_generic::{GenlFamily, GenlHeader};

use crate::{
    Nl80211Attr, Nl80211BandTypes, Nl80211Command, Nl80211Message,
    Nl80211NanConfigAttr,
};

fn assert_genl_message_fixture(expected: Nl80211Message, raw: &[u8]) {
    let header = GenlHeader::parse(&raw[..4]).unwrap();
    let parsed = Nl80211Message::parse_with_param(&raw[4..], header).unwrap();
    assert_eq!(expected, parsed);
    assert_eq!(parsed.command(), raw[0]);

    let mut emitted = vec![0xff];
    expected.emit(&mut emitted).unwrap();
    assert_eq!(emitted[0], 0xff);
    assert_eq!(&raw[4..], &emitted[1..]);
}

#[test]
fn nan_next_dw_notification_message_from_kernel_source() {
    // Provenance: nl80211.h:1359-1366,1690
    // (NL80211_CMD_NAN_NEXT_DW_NOTIFICATION = 158 = 0x9e) and nl80211.c
    // cfg80211_next_nan_dw_notif():23454-23491. Emits WIPHY, WDEV, and
    // WIPHY_FREQ (5220 MHz), with no IFINDEX.
    let raw = vec![
        0x9e, 0x01, 0x00, 0x00, 0x08, 0x00, 0x01, 0x00, 0x04, 0x03, 0x02, 0x01,
        0x0c, 0x00, 0x99, 0x00, 0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01,
        0x08, 0x00, 0x26, 0x00, 0x64, 0x14, 0x00, 0x00,
    ];
    let expected = Nl80211Message::new(
        Nl80211Command::NanNextDwNotification,
        vec![
            Nl80211Attr::Wiphy(0x0102_0304),
            Nl80211Attr::Wdev(0x0102_0304_0506_0708),
            Nl80211Attr::WiphyFreq(5220),
        ],
    );

    assert_genl_message_fixture(expected, &raw);
}

#[test]
fn nan_cluster_joined_new_and_existing_messages_from_kernel_source() {
    // Provenance: nl80211.h:1367-1372,1691,3050-3052
    // (NL80211_CMD_NAN_CLUSTER_JOINED = 159 = 0x9f,
    // NL80211_ATTR_NAN_NEW_CLUSTER = 343 = 0x0157) and nl80211.c
    // cfg80211_nan_cluster_joined():23493-23534.
    let new_cluster_raw = vec![
        0x9f, 0x01, 0x00, 0x00, 0x08, 0x00, 0x01, 0x00, 0x04, 0x03, 0x02, 0x01,
        0x0c, 0x00, 0x99, 0x00, 0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01,
        0x0a, 0x00, 0x06, 0x00, 0x50, 0x6f, 0x9a, 0x01, 0x02, 0x03, 0x00, 0x00,
        0x04, 0x00, 0x57, 0x01,
    ];
    assert_genl_message_fixture(
        Nl80211Message::new(
            Nl80211Command::NanClusterJoined,
            vec![
                Nl80211Attr::Wiphy(0x0102_0304),
                Nl80211Attr::Wdev(0x0102_0304_0506_0708),
                Nl80211Attr::Mac([0x50, 0x6f, 0x9a, 0x01, 0x02, 0x03]),
                Nl80211Attr::NanNewCluster,
            ],
        ),
        &new_cluster_raw,
    );

    // Companion vector with NL80211_ATTR_NAN_NEW_CLUSTER absent when joining
    // an existing cluster.
    let existing_cluster_raw = vec![
        0x9f, 0x01, 0x00, 0x00, 0x08, 0x00, 0x01, 0x00, 0x04, 0x03, 0x02, 0x01,
        0x0c, 0x00, 0x99, 0x00, 0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01,
        0x0a, 0x00, 0x06, 0x00, 0x50, 0x6f, 0x9a, 0x04, 0x05, 0x06, 0x00, 0x00,
    ];
    assert_genl_message_fixture(
        Nl80211Message::new(
            Nl80211Command::NanClusterJoined,
            vec![
                Nl80211Attr::Wiphy(0x0102_0304),
                Nl80211Attr::Wdev(0x0102_0304_0506_0708),
                Nl80211Attr::Mac([0x50, 0x6f, 0x9a, 0x04, 0x05, 0x06]),
            ],
        ),
        &existing_cluster_raw,
    );
}

#[test]
fn nan_unmodeled_commands_including_160_roundtrip_as_other() {
    // Provenance: nl80211.h:1686-1704 at torvalds/linux 66498c75b4f8.
    // Command 158 (NAN_NEXT_DW_NOTIFICATION) and 159 (NAN_CLUSTER_JOINED) are
    // modeled; 160 (NL80211_CMD_INCUMBENT_SIGNAL_DETECT) as well as 156, 157,
    // and 161..=167 remain unmodeled and preserve their raw IDs via Other(u8).
    assert_eq!(
        Nl80211Command::from(158),
        Nl80211Command::NanNextDwNotification
    );
    assert_eq!(u8::from(Nl80211Command::NanNextDwNotification), 158);
    assert_eq!(Nl80211Command::from(159), Nl80211Command::NanClusterJoined);
    assert_eq!(u8::from(Nl80211Command::NanClusterJoined), 159);

    for raw_cmd in [156u8, 157, 160, 161, 162, 163, 164, 165, 166, 167] {
        assert_eq!(
            Nl80211Command::from(raw_cmd),
            Nl80211Command::Other(raw_cmd)
        );
        assert_eq!(u8::from(Nl80211Command::Other(raw_cmd)), raw_cmd);
    }

    // Full message round-trip for unmodeled command 160 (0xa0).
    let raw_160 = vec![
        0xa0, 0x01, 0x00, 0x00, 0x08, 0x00, 0x01, 0x00, 0x04, 0x03, 0x02, 0x01,
    ];
    assert_genl_message_fixture(
        Nl80211Message::new(
            Nl80211Command::Other(160),
            vec![Nl80211Attr::Wiphy(0x0102_0304)],
        ),
        &raw_160,
    );
}

#[test]
fn nan_start_and_stop_messages_from_kernel_source() {
    // Provenance: nl80211.h:1625-1626 (START_NAN = 115 = 0x73, STOP_NAN = 116
    // = 0x74) and nl80211.c:16708-16734.
    let start_raw = vec![
        0x73, 0x01, 0x00, 0x00, 0x0c, 0x00, 0x99, 0x00, 0x08, 0x07, 0x06, 0x05,
        0x04, 0x03, 0x02, 0x01, 0x05, 0x00, 0xee, 0x00, 0x7f, 0x00, 0x00, 0x00,
        0x08, 0x00, 0xef, 0x00, 0x01, 0x00, 0x00, 0x00, 0x08, 0x00, 0x56, 0x81,
        0x04, 0x00, 0x08, 0x00,
    ];
    assert_genl_message_fixture(
        Nl80211Message::new(
            Nl80211Command::StartNan,
            vec![
                Nl80211Attr::Wdev(0x0102_0304_0506_0708),
                Nl80211Attr::NanMasterPreference(0x7f),
                Nl80211Attr::Bands(Nl80211BandTypes::Band2GHz),
                Nl80211Attr::NanConfig(vec![
                    Nl80211NanConfigAttr::NotifyDiscoveryWindow,
                ]),
            ],
        ),
        &start_raw,
    );

    let stop_raw = vec![
        0x74, 0x01, 0x00, 0x00, 0x0c, 0x00, 0x99, 0x00, 0x08, 0x07, 0x06, 0x05,
        0x04, 0x03, 0x02, 0x01,
    ];
    assert_genl_message_fixture(
        Nl80211Message::new(
            Nl80211Command::StopNan,
            vec![Nl80211Attr::Wdev(0x0102_0304_0506_0708)],
        ),
        &stop_raw,
    );
}
