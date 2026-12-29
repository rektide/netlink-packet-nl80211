// SPDX-License-Identifier: MIT

use netlink_packet_core::{
    append_u16, parse_i8, parse_u16, parse_u8, DecodeError, DefaultNla,
    EmitWriter, Emitable, EncodeError, EncodeErrorKind, ErrorContext, Nla,
    NlaBuffer, Parseable, NLA_F_NESTED,
};

use super::{exact, parse_nlas};
use crate::Nl80211BandType;

const CLUSTER_ID: u16 = 1;
const EXTRA_ATTRS: u16 = 2;
const VENDOR_ELEMS: u16 = 3;
const BAND_CONFIGS: u16 = 4;
const SCAN_PERIOD: u16 = 5;
const SCAN_DWELL_TIME: u16 = 6;
const DISCOVERY_BEACON_INTERVAL: u16 = 7;
const NOTIFY_DW: u16 = 8;

/// Nested attributes in `NL80211_ATTR_NAN_CONFIG` (342).
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub enum Nl80211NanConfigAttr {
    ClusterId([u8; 6]),
    ExtraAttributes(Vec<u8>),
    VendorElements(Vec<u8>),
    BandConfigs(Vec<Nl80211NanBandConfig>),
    ScanPeriod(u16),
    ScanDwellTime(u16),
    DiscoveryBeaconInterval(u8),
    NotifyDiscoveryWindow,
    Other(DefaultNla),
}

impl Nla for Nl80211NanConfigAttr {
    fn kind(&self) -> u16 {
        match self {
            Self::ClusterId(_) => CLUSTER_ID,
            Self::ExtraAttributes(_) => EXTRA_ATTRS,
            Self::VendorElements(_) => VENDOR_ELEMS,
            Self::BandConfigs(_) => BAND_CONFIGS | NLA_F_NESTED,
            Self::ScanPeriod(_) => SCAN_PERIOD,
            Self::ScanDwellTime(_) => SCAN_DWELL_TIME,
            Self::DiscoveryBeaconInterval(_) => DISCOVERY_BEACON_INTERVAL,
            Self::NotifyDiscoveryWindow => NOTIFY_DW,
            Self::Other(v) => v.kind(),
        }
    }

    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            Self::ClusterId(v) => out.extend_from_slice(v),
            Self::ExtraAttributes(v) | Self::VendorElements(v) => {
                out.extend_from_slice(v)
            }
            Self::BandConfigs(v) => v.as_slice().emit_nested(out)?,
            Self::ScanPeriod(v) | Self::ScanDwellTime(v) => append_u16(out, *v),
            Self::DiscoveryBeaconInterval(v) => out.push(*v),
            Self::NotifyDiscoveryWindow => {}
            Self::Other(v) => v.emit_value(out)?,
        }
        Ok(())
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for Nl80211NanConfigAttr {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        let p = buf.value();
        Ok(match buf.kind_bare() {
            CLUSTER_ID => Self::ClusterId(exact(p, "NAN cluster ID")?),
            EXTRA_ATTRS => Self::ExtraAttributes(p.to_vec()),
            VENDOR_ELEMS => Self::VendorElements(p.to_vec()),
            BAND_CONFIGS => Self::BandConfigs(parse_nlas(
                p,
                "invalid NAN band configuration list",
            )?),
            SCAN_PERIOD => Self::ScanPeriod(
                parse_u16(p).context("invalid NAN scan period")?,
            ),
            SCAN_DWELL_TIME => Self::ScanDwellTime(
                parse_u16(p).context("invalid NAN scan dwell time")?,
            ),
            DISCOVERY_BEACON_INTERVAL => Self::DiscoveryBeaconInterval(
                parse_u8(p).context("invalid NAN discovery beacon interval")?,
            ),
            NOTIFY_DW => Self::NotifyDiscoveryWindow,
            _ => Self::Other(
                DefaultNla::parse(buf)
                    .context("invalid unknown NAN configuration")?,
            ),
        })
    }
}

/// One indexed entry in `NL80211_NAN_CONF_BAND_CONFIGS`.
#[derive(Debug, PartialEq, Eq, Clone)]
pub struct Nl80211NanBandConfig {
    pub index: u16,
    pub attributes: Vec<Nl80211NanBandConfigAttr>,
}

impl Nl80211NanBandConfig {
    pub fn new(index: u16, attributes: Vec<Nl80211NanBandConfigAttr>) -> Self {
        Self { index, attributes }
    }
}

impl Nla for Nl80211NanBandConfig {
    fn kind(&self) -> u16 {
        self.index | NLA_F_NESTED
    }

    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        self.attributes.as_slice().emit_nested(out)?;
        Ok(())
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for Nl80211NanBandConfig {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        Ok(Self {
            index: buf.kind_bare(),
            attributes: parse_nlas(
                buf.value(),
                "invalid NAN band configuration",
            )?,
        })
    }
}

const BAND: u16 = 1;
const FREQ: u16 = 2;
const RSSI_CLOSE: u16 = 3;
const RSSI_MIDDLE: u16 = 4;
const WAKE_DW: u16 = 5;
const DISABLE_SCAN: u16 = 6;

/// Nested attributes in an entry of `NL80211_NAN_CONF_BAND_CONFIGS`.
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub enum Nl80211NanBandConfigAttr {
    Band(Nl80211BandType),
    Frequency(u16),
    RssiClose(i8),
    RssiMiddle(i8),
    WakeDiscoveryWindow(u8),
    DisableScan,
    Other(DefaultNla),
}

impl Nla for Nl80211NanBandConfigAttr {
    fn kind(&self) -> u16 {
        match self {
            Self::Band(_) => BAND,
            Self::Frequency(_) => FREQ,
            Self::RssiClose(_) => RSSI_CLOSE,
            Self::RssiMiddle(_) => RSSI_MIDDLE,
            Self::WakeDiscoveryWindow(_) => WAKE_DW,
            Self::DisableScan => DISABLE_SCAN,
            Self::Other(v) => v.kind(),
        }
    }

    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            Self::Band(v) => {
                let raw = u16::from(*v);
                let band = u8::try_from(raw).map_err(|_| {
                    EncodeError::new(
                        EncodeErrorKind::InvalidValue,
                        format!("NAN band value {raw} exceeds u8 wire width"),
                    )
                })?;
                out.push(band);
            }
            Self::Frequency(v) => append_u16(out, *v),
            Self::RssiClose(v) | Self::RssiMiddle(v) => out.push(*v as u8),
            Self::WakeDiscoveryWindow(v) => out.push(*v),
            Self::DisableScan => {}
            Self::Other(v) => v.emit_value(out)?,
        }
        Ok(())
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for Nl80211NanBandConfigAttr {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        let p = buf.value();
        Ok(match buf.kind_bare() {
            BAND => Self::Band(Nl80211BandType::from(
                parse_u8(p).context("invalid NAN band")? as u16,
            )),
            FREQ => Self::Frequency(
                parse_u16(p).context("invalid NAN discovery frequency")?,
            ),
            RSSI_CLOSE => {
                Self::RssiClose(parse_i8(p).context("invalid NAN close RSSI")?)
            }
            RSSI_MIDDLE => Self::RssiMiddle(
                parse_i8(p).context("invalid NAN middle RSSI")?,
            ),
            WAKE_DW => Self::WakeDiscoveryWindow(
                parse_u8(p).context("invalid NAN wake DW")?,
            ),
            DISABLE_SCAN => Self::DisableScan,
            _ => Self::Other(
                DefaultNla::parse(buf)
                    .context("invalid unknown NAN band configuration")?,
            ),
        })
    }
}
