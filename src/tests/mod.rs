// SPDX-License-Identifier: MIT

mod action;
mod ap;
mod assoc;
mod auth;
mod auth_assoc;
mod band;
mod command;
mod connect;
mod control_port_frame;
mod cqm;
mod disconnect;
mod eapol;
mod element;
mod feature;
mod frame;
mod ft;
mod kde;
mod key;
mod management_frame;
mod mlo;
mod nan_capability;
mod nan_command;
mod nan_config;
mod neighbor_report;
mod radar;
mod reg;
mod register_frame;
mod roaming;
mod rrm;
mod scan;
mod ssid;
mod station;
mod tx_no_cck_rate;
mod wifi4;
mod wiphy;
mod wnm;
mod wowlan;

use netlink_packet_core::{Emitable, NlasIterator, Parseable};

use crate::Nl80211Attr;

fn assert_attributes_fixture(expected: Vec<Nl80211Attr>, raw: &[u8]) {
    let parsed = NlasIterator::new(raw)
        .unwrap()
        .map(|nla| Nl80211Attr::parse(&nla).unwrap())
        .collect::<Vec<_>>();
    assert_eq!(expected, parsed);

    // The writer appends, preserving existing bytes as well as NLA padding.
    let mut emitted = vec![0xff];
    expected.as_slice().emit(&mut emitted).unwrap();
    assert_eq!(emitted[0], 0xff);
    assert_eq!(raw, &emitted[1..]);
}
