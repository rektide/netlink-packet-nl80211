// SPDX-License-Identifier: MIT

//! Neighbor Awareness Networking (NAN) synchronized discovery wire types.
//!
//! Covers nested attributes for `NL80211_ATTR_NAN_CAPABILITIES` (344) and
//! `NL80211_ATTR_NAN_CONFIG` (342). Raw `Vec<*Attr>` lists preserve wire
//! order, duplicates, and unknown attributes; [`Nl80211NanCapabilities`] and
//! [`Nl80211NanPhyCapabilities`] offer typed projections over those source
//! slices without consuming them.

mod capability;
mod config;

use netlink_packet_core::DecodeError;

pub use self::{
    capability::{
        Nl80211NanCapabilities, Nl80211NanCapabilitiesAttr,
        Nl80211NanPhyCapabilities, Nl80211NanPhyCapabilitiesAttr,
    },
    config::{
        Nl80211NanBandConfig, Nl80211NanBandConfigAttr, Nl80211NanConfigAttr,
    },
};

pub(crate) fn exact<const N: usize>(
    payload: &[u8],
    name: &str,
) -> Result<[u8; N], DecodeError> {
    payload.try_into().map_err(|_| {
        format!(
            "Invalid {name} length {}, expected exactly {N}",
            payload.len()
        )
        .into()
    })
}

use crate::bytes::parse_nlas;
